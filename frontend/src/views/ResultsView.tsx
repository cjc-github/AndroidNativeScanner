import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useConsole } from "../state";
import { apiFetch, readJson } from "../shared/api";
import { CopyButton, KV, Pager, SearchInput, type KVRow } from "../components/common";
import { ProgressCard } from "../components/ProgressCard";
import { ResultListView } from "./ResultsListView";
import { AnalyzerPanel } from "./resultAnalyzers";
import { RawPanel, SummaryPanel } from "./resultSummary";
import {
  CAP_GROUPS,
  CAP_META,
  CONF_LABEL,
  RISK_LABEL,
  RISK_LEVEL,
  SEV_LABEL,
  STATUS_LABEL,
  diagCnMessage,
  findingCnMessage,
  fieldLabel,
  groupOf,
} from "../shared/meta";
import {
  baseFileName,
  DEFAULT_PAGE_SIZE,
  clampPage,
  copyText,
  downloadCsv,
  fmtBytes,
  fmtCount,
  fmtMs,
  fmtTime,
  sevRank,
  statusClass,
  triggerDownload,
} from "../shared/format";
import { buildHtmlReport, buildMarkdown, reportBaseName } from "../shared/report";
import { readStoredRecord, writeStoredRecord } from "../shared/persist";
import type {
  AnalyzeResponse,
  AnalyzerResult,
  Diagnostic,
  Finding,
  Run,
  ScanResult,
  SymbolFunction,
} from "../shared/types";

const RESULT_GROUPS_KEY = "soinsight.results.groups.v1";
const RESULT_TEXT_OPEN_KEY = "soinsight.results.text-open.v1";

/* ================= empty / progress ================= */

function EmptyState({ kind, message }: { kind: string; message?: string }) {
  const s = useConsole();
  const cfg =
    kind === "running"
      ? { title: "正在分析，请稍候…", hint: "分析在本机 Python 实算，结果出来后按分析器分 Tab 展示。", cls: "" }
      : kind === "error"
      ? { title: "分析未完成", hint: "", cls: " es-error" }
      : kind === "notice"
      ? { title: "已停止本次分析", hint: "服务端子进程已终止，可重新选择能力后再次运行。", cls: " es-notice" }
      : {
          title: "还没有分析结果",
          hint: "进入「项目管理」的项目详情，创建任务（选择目标文件和分析能力）并运行。",
          cls: "",
        };
  return (
    <div id="empty-state" className={cfg.cls.trim() || undefined}>
      <div className="es-title">{cfg.title}</div>
      <div className="es-hint">
        {message ? message : cfg.hint}
        {message && cfg.hint ? (
          <>
            <br />
            {cfg.hint}
          </>
        ) : null}
      </div>
      <div className="es-back">
        <button className="small" type="button" onClick={() => s.setView("config")}>
          返回项目管理
        </button>
      </div>
    </div>
  );
}

/* ================= result summary ================= */

function capabilityName(id: string, catalog?: Record<string, { name: string }>): string {
  const remote = catalog && catalog[id];
  const local = CAP_META[id];
  return (remote && remote.name) || (local && local.name) || id;
}

function resultGroupsFor(ids: string[]) {
  const seen: Record<string, boolean> = {};
  const groups: string[] = [];
  ids.forEach((id) => {
    const key = groupOf(id);
    if (seen[key]) return;
    seen[key] = true;
    groups.push(key);
  });
  return groups.map((key) => CAP_GROUPS.filter((g) => g.key === key)[0] || { key, name: key || "其他", open: false });
}

/* ================= batch ================= */


function BatchResults({
  data,
  onOpenTarget,
}: {
  data: AnalyzeResponse;
  onOpenTarget?: (path: string) => void;
}) {
  const s = useConsole();
  const payload = data.payload || {};
  const summary = payload.summary || {};
  const rawDocuments = payload.results;
  const documents = rawDocuments || {};
  const paths = Object.keys(documents);
  const rawFailed = summary.failed;
  const failedPaths = rawFailed || [];
  const exitOk = data.exit_code === 0;
  const [pathPage, setPathPage] = useState(1);
  const [failedPage, setFailedPage] = useState(1);
  useEffect(() => setPathPage(1), [rawDocuments]);
  useEffect(() => setFailedPage(1), [rawFailed]);
  const pathCur = clampPage(pathPage, paths.length, DEFAULT_PAGE_SIZE);
  const pathStart = (pathCur - 1) * DEFAULT_PAGE_SIZE;
  const visiblePaths = paths.slice(pathStart, pathStart + DEFAULT_PAGE_SIZE);
  const failedCur = clampPage(failedPage, failedPaths.length, DEFAULT_PAGE_SIZE);
  const failedStart = (failedCur - 1) * DEFAULT_PAGE_SIZE;
  const visibleFailed = failedPaths.slice(failedStart, failedStart + DEFAULT_PAGE_SIZE);
  return (
    <>
      <div className="proj-topbar">
        <button type="button" className="back-btn" onClick={() => s.setView("results")}>
          ← 返回
        </button>
        <nav className="breadcrumb" aria-label="层级导航">
          <button type="button" className="crumb" onClick={() => s.setView("results")}>
            分析结果
          </button>
          {s.currentRun && (
            <>
              <span className="crumb-sep">/</span>
              <button
                type="button"
                className="crumb"
                onClick={() => s.openProjectDetail(Number(s.currentRun!.project_id))}
              >
                {s.currentRun.project_name || "项目"}
              </button>
              <span className="crumb-sep">/</span>
              <button
                type="button"
                className="crumb"
                onClick={() => void s.openTaskDetail(Number(s.currentRun!.task_id))}
              >
                {s.currentRun.task_name || "任务"}
              </button>
              <span className="crumb-sep">/</span>
              <span className="crumb current">实例 {s.currentRun.seq}</span>
            </>
          )}
        </nav>
      </div>
      <div className="result-meta">
        <span className={"chip " + (exitOk ? "ok" : "warn")}>退出码 {data.exit_code}</span>
        <span className="chip info">目标 {summary.target_count || paths.length} 个</span>
        <span className="chip info">完成 {summary.completed_count || paths.length} 个</span>
        <span className={"chip " + (summary.failed_count ? "warn" : "ok")}>
          失败 {summary.failed_count || 0} 个
        </span>
        <span className="chip info">发现项 {summary.finding_count || 0} 条</span>
        <div className="meta-line">
          <span className="meta-label">等价命令：</span>
          <code className="cmd">{(data.command || []).join(" ")}</code>
          <button
            className="small"
            onClick={(e) => copyText((data.command || []).join(" "), e.currentTarget)}
          >
            复制命令
          </button>
        </div>
      </div>
      {failedPaths.length ? (
        <div className="notice">
          <b>失败的目标：</b>
          <br />
          {visibleFailed.map((p, i) => (
            <span key={failedStart + i}>
              {p}
              <br />
            </span>
          ))}
          <Pager
            page={failedCur}
            total={failedPaths.length}
            label="个失败目标"
            onPage={setFailedPage}
          />
        </div>
      ) : null}
      <div className="panel">
        <h3>逐目标结果</h3>
        {visiblePaths.map((path) => {
          const scan = documents[path] || ({} as ScanResult);
          const findings = (scan.findings || []).length;
          const analyzers = Object.keys(scan.results || {}).length;
          return (
            <div className="meta-line batch-target-row" key={path}>
              {onOpenTarget ? (
                <button
                  type="button"
                  className="name-link batch-target-link"
                  title={"查看该目标的详细结果：" + path}
                  onClick={() => onOpenTarget(path)}
                >
                  <code className="cmd">{path}</code>
                </button>
              ) : (
                <code className="cmd">{path}</code>
              )}
              <span className="chip info">{analyzers} 个分析器</span>
              <span className={"chip " + (findings ? "warn" : "ok")}>{findings} 条发现项</span>
              {onOpenTarget && (
                <button
                  type="button"
                  className="small"
                  onClick={() => onOpenTarget(path)}
                >
                  查看结果
                </button>
              )}
            </div>
          );
        })}
        {paths.length > 0 && (
          <Pager
            page={pathCur}
            total={paths.length}
            label="个目标"
            onPage={setPathPage}
          />
        )}
      </div>
    </>
  );
}

/* ================= main results ================= */

function ResultBody({
  response,
  scanOverride,
  batchPath,
  onBackBatch,
  lazy,
}: {
  response: AnalyzeResponse;
  scanOverride?: ScanResult;
  batchPath?: string | null;
  onBackBatch?: () => void;
  lazy?: boolean;
}) {
  const s = useConsole();
  const [analyzerCache, setAnalyzerCache] = useState<Record<string, AnalyzerResult>>({});
  const [analyzerLoading, setAnalyzerLoading] = useState<string | null>(null);
  const [fullResponse, setFullResponse] = useState<AnalyzeResponse | null>(null);
  const [fullLoading, setFullLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const sourceResponse = fullResponse || response;
  const effectiveResponse = useMemo<AnalyzeResponse>(
    () =>
      scanOverride
        ? {
            ...sourceResponse,
            report: undefined,
            payload: {
              ...(sourceResponse.payload || {}),
              result: scanOverride,
              summary: undefined,
              results: undefined,
            },
          }
        : sourceResponse,
    [sourceResponse, scanOverride]
  );
  const scan = effectiveResponse.payload?.result || {};
  const summaryResults = scan.results || {};
  const results = useMemo(
    () => ({ ...summaryResults, ...analyzerCache }),
    [summaryResults, analyzerCache]
  );
  const order =
    scan.resolved_analyzers && scan.resolved_analyzers.length
      ? scan.resolved_analyzers
      : Object.keys(results);
  const ids = order.filter((id) => results[id]);
  const activeTab = s.activeTab === "summary" || s.activeTab === "raw" || ids.indexOf(s.activeTab) >= 0
    ? s.activeTab
    : "summary";
  const tabOrder = ["summary", ...ids, "raw"];
  const [tabQuery, setTabQuery] = useState("");
  const [groupOpen, setGroupOpen] = useState<Record<string, boolean>>(() =>
    readStoredRecord(RESULT_GROUPS_KEY)
  );
  useEffect(() => {
    writeStoredRecord(RESULT_GROUPS_KEY, groupOpen);
  }, [groupOpen]);
  const q = tabQuery.trim().toLowerCase();
  const visibleIds = q
    ? ids.filter((id) => (capabilityName(id, s.catalogMeta) + " " + id).toLowerCase().indexOf(q) >= 0)
    : ids;
  const visibleGroups = resultGroupsFor(visibleIds);
  const groupIsOpen = (g: { key: string; open: boolean }) =>
    q ? true : g.key in groupOpen ? !!groupOpen[g.key] : !!g.open;
  const allOpen = visibleGroups.every((g) => groupIsOpen(g));
  const setAllOpen = (open: boolean) => {
    const next: Record<string, boolean> = {};
    visibleGroups.forEach((g) => (next[g.key] = open));
    setGroupOpen(next);
  };
  const tabsRef = useRef<HTMLDivElement>(null);
  const layoutRef = useRef<HTMLDivElement>(null);
  const panelsRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setAnalyzerCache({});
    setAnalyzerLoading(null);
    setFullResponse(null);
  }, [response, scanOverride]);

  useEffect(() => {
    if (!s.currentRun) return;
    void s.loadResultRuns({ status: "finished", page_size: 100 });
  }, [s.currentRun?.id, s.loadResultRuns]);

  const hasActiveAnalyzer = ids.indexOf(activeTab) >= 0;

  useEffect(() => {
    if (
      !lazy ||
      !s.currentRun?.id ||
      !hasActiveAnalyzer ||
      activeTab === "summary" ||
      activeTab === "raw" ||
      analyzerCache[activeTab]
    ) {
      return;
    }
    let cancelled = false;
    setAnalyzerLoading(activeTab);
    apiFetch(
      `/api/task-runs/${s.currentRun.id}/analyzer/${encodeURIComponent(activeTab)}`,
      { cache: "no-store" }
    )
      .then(readJson<{ ok?: boolean; error?: string; result?: AnalyzerResult }>)
      .then((data) => {
        if (cancelled) return;
        if (!data.ok || !data.result) {
          throw new Error(data.error || "加载分析器结果失败");
        }
        setAnalyzerCache((prev) => ({ ...prev, [activeTab]: data.result! }));
      })
      .catch((err) => {
        if (!cancelled) {
          s.showError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (!cancelled) setAnalyzerLoading(null);
      });
    return () => {
      cancelled = true;
    };
  }, [lazy, activeTab, hasActiveAnalyzer, analyzerCache, s.currentRun?.id, s.showError]);

  const fetchFullResponse = async (): Promise<AnalyzeResponse | null> => {
    if (!lazy || !s.currentRun?.id) return response;
    if (fullResponse) return fullResponse;
    if (fullLoading) return null;
    setFullLoading(true);
    try {
      const data = await apiFetch("/api/task-runs/" + s.currentRun.id, {
        cache: "no-store",
      }).then(readJson<{ run?: Run; error?: string }>);
      const full = data.run?.result || null;
      if (!full) throw new Error(data.error || "加载完整结果失败");
      setFullResponse(full);
      return full;
    } catch (err) {
      s.showError(err instanceof Error ? err.message : String(err));
      return null;
    } finally {
      setFullLoading(false);
    }
  };

  useEffect(() => {
    if (activeTab === "raw" && lazy && !fullResponse && !fullLoading) {
      void fetchFullResponse();
    }
  }, [activeTab, lazy, fullResponse, fullLoading]);

  const exportFullReport = async (kind: "md" | "html") => {
    setExporting(true);
    try {
      let baseResponse: AnalyzeResponse | null = fullResponse || response;
      if (lazy && !fullResponse) {
        baseResponse = await fetchFullResponse();
      }
      if (!baseResponse) return;
      const scoped = scanOverride
        ? {
            ...baseResponse,
            report: undefined,
            payload: {
              ...(baseResponse.payload || {}),
              result: scanOverride,
              summary: undefined,
              results: undefined,
            },
          }
        : baseResponse;
      const base = reportBaseName(scoped) + ".report." + kind;
      if (kind === "md") {
        triggerDownload(
          new Blob([buildMarkdown(scoped)], { type: "text/markdown;charset=utf-8" }),
          base
        );
      } else {
        triggerDownload(
          new Blob([buildHtmlReport(scoped)], { type: "text/html;charset=utf-8" }),
          base
        );
      }
    } finally {
      setExporting(false);
    }
  };

  const currentRun = s.currentRun;
  const switchRuns = useMemo(() => {
    const list = s.resultRuns.filter((run) => run.status !== "running");
    if (currentRun && !list.some((run) => run.id === currentRun.id)) {
      return [currentRun, ...list];
    }
    return list;
  }, [s.resultRuns, currentRun]);

  useLayoutEffect(() => {
    const layout = layoutRef.current;
    if (!layout) return;
    const stage = layout.closest(".stage");
    const fit = () => {
      if (window.matchMedia("(max-width: 860px)").matches) {
        layout.classList.remove("is-fitted");
        layout.style.removeProperty("height");
        stage?.classList.remove("has-fitted-results");
        return;
      }
      const footer = document.querySelector("footer");
      const footerHeight = footer ? footer.getBoundingClientRect().height : 0;
      const top = layout.getBoundingClientRect().top;
      const available = Math.max(320, Math.floor(window.innerHeight - top - footerHeight - 16));
      layout.style.height = available + "px";
      layout.classList.add("is-fitted");
      stage?.classList.add("has-fitted-results");
    };
    fit();
    window.addEventListener("resize", fit);
    return () => {
      window.removeEventListener("resize", fit);
      stage?.classList.remove("has-fitted-results");
    };
  }, [s.currentRun, batchPath, scanOverride]);

  useEffect(() => {
    const el = tabsRef.current?.querySelector(".tab.active");
    if (el && "scrollIntoView" in el) {
      try {
        (el as HTMLElement).scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
      } catch {
        (el as HTMLElement).scrollIntoView();
      }
    }
    if (panelsRef.current) panelsRef.current.scrollTop = 0;
  }, [activeTab]);

  return (
    <>
      <div className="proj-topbar">
        <button type="button" className="back-btn" onClick={() => s.setView("results")}>
          ← 返回
        </button>
        <nav className="breadcrumb" aria-label="层级导航">
          <button type="button" className="crumb" onClick={() => s.setView("results")}>
            分析结果
          </button>
          {currentRun && (
            <>
              <span className="crumb-sep">/</span>
              <button
                type="button"
                className="crumb"
                onClick={() => s.openProjectDetail(Number(currentRun.project_id))}
              >
                {currentRun.project_name || "项目"}
              </button>
              <span className="crumb-sep">/</span>
              <button
                type="button"
                className="crumb"
                onClick={() => void s.openTaskDetail(Number(currentRun.task_id))}
              >
                {currentRun.task_name || "任务"}
              </button>
              <span className="crumb-sep">/</span>
              <span className="crumb current">实例 {currentRun.seq}</span>
            </>
          )}
          {batchPath && (
            <>
              <span className="crumb-sep">/</span>
              {onBackBatch ? (
                <button type="button" className="crumb" onClick={onBackBatch}>
                  批量结果
                </button>
              ) : (
                <span className="crumb">批量结果</span>
              )}
              <span className="crumb-sep">/</span>
              <span className="crumb current" title={batchPath}>
                {baseFileName(batchPath)}
              </span>
            </>
          )}
        </nav>
        {currentRun && switchRuns.length > 1 && (
          <select
            className="filter-select result-run-select"
            aria-label="切换运行实例"
            title="切换查看其它历史分析结果"
            value={currentRun.id}
            onChange={(e) => {
              const nextId = Number(e.target.value);
              if (nextId && nextId !== currentRun.id) void s.viewTaskRun(nextId);
            }}
          >
            {switchRuns.map((run) => (
              <option key={run.id} value={run.id}>
                {run.project_name ? run.project_name + " · " : ""}
                {run.task_name || "任务"} · 实例 {run.seq}
              </option>
            ))}
          </select>
        )}
      </div>
      <div id="result-body">
        <div className="result-layout" ref={layoutRef}>
          <div className="tabs-wrap">
            <div className="tabs-toolbar">
              <SearchInput
                className="tab-search"
                aria-label="搜索分析器"
                placeholder="搜索分析器名称 / ID…"
                spellCheck={false}
                value={tabQuery}
                onValueChange={setTabQuery}
              />
              {visibleGroups.length > 1 && (
                <button
                  type="button"
                  className="small"
                  onClick={() => setAllOpen(!allOpen)}
                >
                  {allOpen ? "全部折叠" : "全部展开"}
                </button>
              )}
            </div>
            <div
              className="tabs"
              id="result-tabs"
              role="tablist"
              ref={tabsRef}
              onKeyDown={(e) => {
                if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
                e.preventDefault();
                const delta = e.key === "ArrowDown" ? 1 : -1;
                const cur = tabOrder.indexOf(activeTab);
                const next = Math.min(
                  tabOrder.length - 1,
                  Math.max(0, (cur < 0 ? 0 : cur) + delta)
                );
                s.setActiveTab(tabOrder[next]);
              }}
            >
              <button
                type="button"
                className={"tab" + (activeTab === "summary" ? " active" : "")}
                role="tab"
                aria-selected={activeTab === "summary"}
                tabIndex={activeTab === "summary" ? 0 : -1}
                onClick={() => s.setActiveTab("summary")}
              >
                <span className="label">概览</span>
              </button>
              {visibleGroups.map((group) => {
                const items = visibleIds.filter((id) => groupOf(id) === group.key);
                return (
                  <details
                    className="result-group"
                    key={group.key}
                    open={groupIsOpen(group)}
                    onToggle={(e) => {
                      const el = e.currentTarget;
                      setGroupOpen((prev) => {
                        const cur = group.key in prev ? !!prev[group.key] : !!group.open;
                        if (cur === el.open) return prev;
                        return { ...prev, [group.key]: el.open };
                      });
                    }}
                  >
                    <summary>
                      <span className="rgg-name">{group.name}</span>
                      <span className="rgg-count">{items.length}</span>
                    </summary>
                    <div className="result-group-body">
                      {items.map((id) => {
                        const r = results[id] || {};
                        return (
                          <button
                            type="button"
                            className={"tab" + (activeTab === id ? " active" : "")}
                            role="tab"
                            aria-selected={activeTab === id}
                            tabIndex={activeTab === id ? 0 : -1}
                            title={id}
                            key={id}
                            onClick={() => s.setActiveTab(id)}
                          >
                            <span className="label">{capabilityName(id, s.catalogMeta)}</span>
                            <span className="id">{id}</span>
                            {typeof r.duration_ms === "number" && (
                              <span className="dur">{fmtMs(r.duration_ms)}</span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </details>
                );
              })}
              {q && !visibleIds.length ? (
                <div className="tab-no-hit">没有匹配「{tabQuery}」的分析器</div>
              ) : null}
              <button
                type="button"
                className={"tab" + (activeTab === "raw" ? " active" : "")}
                role="tab"
                aria-selected={activeTab === "raw"}
                tabIndex={activeTab === "raw" ? 0 : -1}
                onClick={() => s.setActiveTab("raw")}
              >
                <span className="label">原始 JSON</span>
              </button>
            </div>
          </div>
          <div className="tab-panels" id="result-panels" ref={panelsRef}>
            {activeTab === "summary" ? (
              <SummaryPanel
                scan={scan}
                response={effectiveResponse}
                onExportReport={(kind) => void exportFullReport(kind)}
                exporting={exporting}
              />
            ) : null}
            {hasActiveAnalyzer ? (
              lazy && analyzerLoading === activeTab && !analyzerCache[activeTab] ? (
                <div className="tab-panel active">
                  <div className="note">正在加载分析器结果…</div>
                </div>
              ) : (
                <AnalyzerPanel
                  key={activeTab}
                  id={activeTab}
                  result={results[activeTab] || {}}
                  active
                  name={capabilityName(activeTab, s.catalogMeta)}
                />
              )
            ) : null}
            {activeTab === "raw" ? (
              lazy && !fullResponse ? (
                <div className="tab-panel active">
                  <div className="note">正在加载完整结果…</div>
                </div>
              ) : (
                <RawPanel
                  response={effectiveResponse}
                  targetName={batchPath || undefined}
                />
              )
            ) : null}
          </div>
        </div>
      </div>
    </>
  );
}

export function ResultsView() {
  const s = useConsole();
  const progress = s.progress;
  const [batchPath, setBatchPath] = useState<string | null>(null);

  const [batchDetail, setBatchDetail] = useState<{ path: string; scan: ScanResult } | null>(null);
  const [batchDetailLoading, setBatchDetailLoading] = useState(false);

  useEffect(() => {
    setBatchPath(null);
    setBatchDetail(null);
    setBatchDetailLoading(false);
  }, [s.response, s.currentRun]);

  const batchDocuments = s.response?.payload?.results;

  useEffect(() => {
    if (!batchPath) {
      setBatchDetail(null);
      return;
    }
    const reserved = batchDocuments && batchDocuments[batchPath];
    if (!s.currentRun?.result_lazy || !s.currentRun.id || !reserved) {
      setBatchDetail(null);
      setBatchDetailLoading(false);
      return;
    }
    let cancelled = false;
    setBatchDetailLoading(true);
    apiFetch(
      `/api/task-runs/${s.currentRun.id}/target?path=${encodeURIComponent(batchPath)}`,
      { cache: "no-store" }
    )
      .then(readJson<{ ok?: boolean; error?: string; result?: ScanResult }>)
      .then((data) => {
        if (cancelled) return;
        if (!data.ok || !data.result) {
          throw new Error(data.error || "加载目标结果失败");
        }
        setBatchDetail({ path: batchPath, scan: data.result });
      })
      .catch((err) => {
        if (!cancelled) s.showError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setBatchDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [batchPath, batchDocuments, s.currentRun?.id, s.currentRun?.result_lazy, s.showError]);

  return (
    <section className="view active" data-view="results">
      {s.running && progress && (
        <ProgressCard
          progress={progress}
          elapsed={s.elapsed}
          timeoutSeconds={s.health?.analysis_timeout_seconds || 180}
          cancelling={s.cancelling}
          onCancel={() => void s.cancelRun()}
        />
      )}

      {s.resultsMode === "list" ? (
        <ResultListView />
      ) : (
        <section id="results">
          {s.response && s.response.payload ? (
            s.response.payload.summary ? (
              batchPath && batchDocuments && batchDocuments[batchPath] ? (
                s.currentRun?.result_lazy ? (
                  batchDetail && batchDetail.path === batchPath ? (
                    <ResultBody
                      key={batchPath}
                      response={s.response}
                      scanOverride={batchDetail.scan}
                      batchPath={batchPath}
                      onBackBatch={() => setBatchPath(null)}
                    />
                  ) : (
                    <div className="panel">
                      <button
                        type="button"
                        className="small"
                        onClick={() => setBatchPath(null)}
                      >
                        ← 返回批量结果
                      </button>
                      <div className="note">
                        {batchDetailLoading ? "正在加载目标结果…" : "目标结果加载失败"}
                      </div>
                    </div>
                  )
                ) : (
                  <ResultBody
                    key={batchPath}
                    response={s.response}
                    scanOverride={batchDocuments[batchPath]}
                    batchPath={batchPath}
                    onBackBatch={() => setBatchPath(null)}
                  />
                )
              ) : (
                <BatchResults
                  data={s.response}
                  onOpenTarget={(path) => {
                    s.setActiveTab("summary");
                    setBatchPath(path);
                    window.scrollTo({ top: 0, behavior: "auto" });
                  }}
                />
              )
            ) : s.response.payload.result ? (
              <ResultBody
                key={s.currentRun?.id ?? "live"}
                response={s.response}
                lazy={!!s.currentRun?.result_lazy}
              />
            ) : s.emptyState ? (
              <EmptyState kind={s.emptyState.kind} message={s.emptyState.message} />
            ) : (
              <EmptyState kind="error" message={s.response.error || "服务未返回分析结果。"} />
            )
          ) : s.emptyState ? (
            <EmptyState kind={s.emptyState.kind} message={s.emptyState.message} />
          ) : (
            <EmptyState kind="idle" />
          )}
        </section>
      )}
    </section>
  );
}
