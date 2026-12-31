import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { apiFetch, readJson } from "./shared/api";
import { parseRoute, routePath, viewPath } from "./shared/routes";
import { CAP_META, CAP_META_ORDER, groupOf, type CapMeta } from "./shared/meta";
import { detectBinaryKind } from "./shared/fileType";
import type {
  AnalyzeResponse,
  AppSettings,
  CatalogMeta,
  CatalogModule,
  Health,
  Overview,
  Preset,
  Project,
  Run,
  Sample,
  StorageStats,
  Task,
  Toast,
  ToastKind,
  Target,
  ViewName,
} from "./shared/types";
import type { CapPreset } from "./components/CapabilityTree";
import { isStyleName } from "./shared/styles";

import type {
  ConfirmState,
  ConsoleStore,
  EditTarget,
  EmptyState,
  LatestState,
  PresetModalState,
  ProgressInfo,
  SubPage,
} from "./stateTypes";

export type {
  ConfirmState,
  ConsoleStore,
  EditTarget,
  EmptyState,
  LatestState,
  PresetModalState,
  ProgressInfo,
  SubPage,
} from "./stateTypes";

const ConsoleContext = createContext<ConsoleStore | null>(null);

const HEALTH_POLL_MS = 15000;

function targetNameFromPath(value: string): string {
  return value.split(/[\\/]/).pop() || value;
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthChecked, setHealthChecked] = useState(false);
  const [healthChecking, setHealthChecking] = useState(false);
  const [settings, setSettings] = useState<AppSettings>({
    analysis_timeout_seconds: 180,
    max_upload_mb: 128,
    max_reports_kept: 20,
    max_concurrent_analyses: 2,
    max_results_kept: 200,
    result_retention_days: 0,
    max_tasks_kept: 0,
  });
  const [storageStats, setStorageStats] = useState<StorageStats | null>(null);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [presets, setPresets] = useState<Preset[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectsLoaded, setProjectsLoaded] = useState(false);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [tasksLoaded, setTasksLoaded] = useState(false);
  const [presetsLoaded, setPresetsLoaded] = useState(false);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [catalogModules, setCatalogModules] = useState<CatalogModule[]>([]);
  const [catalogMeta, setCatalogMeta] = useState<Record<string, CatalogMeta>>({});
  const [registeredAnalyzers, setRegisteredAnalyzers] = useState<string[]>([]);

  const [view, setViewState] = useState<ViewName>("overview");
  const [currentProjectId, setCurrentProjectId] = useState<number | null>(null);
  const [projectQuery, setProjectQuery] = useState("");
  const [projectPage, setProjectPage] = useState(1);
  const [taskPage, setTaskPage] = useState(1);
  const [historyPage, setHistoryPage] = useState(1);
  const [taskRunPage, setTaskRunPage] = useState(1);
  const [subPage, setSubPage] = useState<SubPage | null>(null);

  const [target, setTarget] = useState<Target | null>(null);
  const [uploadTargets, setUploadTargetsState] = useState<Target[]>([]);
  const [mode, setMode] = useState("multi");
  const [capabilities, setCapabilities] = useState<string[]>([]);
  const [include, setInclude] = useState("");
  const [exclude, setExclude] = useState("");
  const [pathValue, setPathValue] = useState("");
  const [targetName, setTargetName] = useState("");
  const targetNameAutoRef = useRef(true);
  const setTargetNameSafe = useCallback((value: string) => {
    targetNameAutoRef.current = false;
    setTargetName(value);
  }, []);
  const fillTargetNames = useCallback((defaultName: string) => {
    const cur = latest.current;
    if (!cur.targetName.trim() || targetNameAutoRef.current) {
      targetNameAutoRef.current = true;
      setTargetName(defaultName);
    }
  }, []);
  const [taskDescription, setTaskDescription] = useState("");
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardStep, setWizardStep] = useState(1);

  const [projectModalOpen, setProjectModalOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<EditTarget | null>(null);
  const [confirm, setConfirm] = useState<ConfirmState | null>(null);
  const [presetModal, setPresetModal] = useState<PresetModalState | null>(null);

  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastSeq = useRef(0);

  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [progress, setProgress] = useState<ProgressInfo | null>(null);
  const [response, setResponse] = useState<AnalyzeResponse | null>(null);
  const [currentRun, setCurrentRun] = useState<Run | null>(null);
  const [resultsMode, setResultsMode] = useState<"list" | "detail">("list");
  const [resultRuns, setResultRuns] = useState<Run[]>([]);
  const [resultRunsTotal, setResultRunsTotal] = useState(0);
  const [resultRunsLoading, setResultRunsLoading] = useState(false);
  const [resultRunsLoaded, setResultRunsLoaded] = useState(false);
  const lastResultQueryRef = useRef<{
    project_id?: string;
    status?: string;
    q?: string;
    page?: number;
    page_size?: number;
  }>({});
  const [activeTab, setActiveTabState] = useState("summary");
  const [summaryProjectName, setSummaryProjectName] = useState("");
  const [summaryTaskName, setSummaryTaskName] = useState("");
  const [emptyState, setEmptyState] = useState<EmptyState | null>({ kind: "idle" });
  const [selectedPresetId, setSelectedPresetIdState] = useState("");
  const [taskRunBusy, setTaskRunBusy] = useState(false);

  const [styleName, setStyleNameState] = useState(() => {
    const saved = document.documentElement.dataset.style;
    return isStyleName(saved) ? saved : "b";
  });

  const [ovProjectsRange, setOvProjectsRange] = useState("7");
  const [ovRecentRange, setOvRecentRange] = useState("3");
  const [ovProjectsPage, setOvProjectsPage] = useState(1);
  const [ovRecentPage, setOvRecentPage] = useState(1);

  const capPresets = useMemo<CapPreset[]>(() => {
    const source = registeredAnalyzers.length ? registeredAnalyzers : CAP_META_ORDER;
    return source.map((id) => {
      const remote = catalogMeta[id];
      const local: CapMeta | undefined = CAP_META[id];
      const name = (remote && remote.name) || (local && local.name) || "";
      return {
        id,
        name: name || id,
        brief: (local && local.brief) || "",
        desc: (local && local.desc) || (remote && remote.desc) || "",
        unknown: !name,
      };
    });
  }, [registeredAnalyzers, catalogMeta]);

  const latest = useRef<LatestState>({} as LatestState);
  latest.current = {
    health,
    view,
    currentProjectId,
    projects,
    tasks,
    presets,
    capPresets,
    target,
    uploadTargets,
    mode,
    capabilities,
    include,
    exclude,
    pathValue,
    targetName,
    taskDescription,
    running,
    cancelling,
    timeout: Number(health?.analysis_timeout_seconds) || 180,
    response,
    selectedPresetId,
    taskRunBusy,
    currentRun,
    subPage,
  };

  const healthRef = useRef<Health | null>(null);
  healthRef.current = health;
  const timeoutRef = useRef(180);
  timeoutRef.current = latest.current.timeout;
  const analyzerSigRef = useRef("");
  const overviewLoadingRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const elapsedTimerRef = useRef<number | null>(null);
  const progressTimerRef = useRef<number | null>(null);
  const batchCancelledRef = useRef(false);
  const taskPollRefs = useRef<Set<number>>(new Set());

  /* ---------- toasts ---------- */

  const showToast = useCallback((message: string, kind: ToastKind) => {
    const id = ++toastSeq.current;
    setToasts((prev) => [...prev, { id, message, kind }].slice(-4));
    window.setTimeout(
      () => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      },
      kind === "error" ? 4500 : 2400
    );
  }, []);
  const showError = useCallback((message: string) => showToast(message, "error"), [showToast]);
  const showNotice = useCallback((message: string) => showToast(message, "notice"), [showToast]);
  const showSuccess = useCallback((message: string) => showToast(message, "success"), [showToast]);

  /* ---------- URL routing ---------- */

  const syncUrl = useCallback((path: string, replace = false) => {
    if (window.location.pathname === path) return;
    const method = replace ? "replaceState" : "pushState";
    window.history[method](null, "", path);
  }, []);

  /* ---------- confirmation ---------- */

  const openConfirm = useCallback(
    (title: string, message: string, action: () => void, okText = "确认删除") => {
      setConfirm({ title, message, okText, action });
    },
    []
  );
  const closeConfirm = useCallback(() => setConfirm(null), []);
  const confirmOk = useCallback(() => {
    setConfirm((cur) => {
      if (cur) {
        const action = cur.action;
        window.setTimeout(action, 0);
      }
      return null;
    });
  }, []);

  /* ---------- data loaders ---------- */

  const loadOverview = useCallback(async () => {
    if (!healthRef.current) {
      setOverview(null);
      return;
    }
    if (overviewLoadingRef.current) return;
    overviewLoadingRef.current = true;
    try {
      const data = await apiFetch("/api/overview", { cache: "no-store", timeout: 8000 }).then(
        readJson<{ ok?: boolean; overview?: Overview }>
      );
      setOverview(data && data.ok ? data.overview || null : null);
    } catch {
      setOverview(null);
    } finally {
      overviewLoadingRef.current = false;
    }
  }, []);

  const loadSamples = useCallback(async () => {
    try {
      const data = await apiFetch("/api/samples", { cache: "no-store" }).then(
        readJson<{ samples?: Sample[] }>
      );
      setSamples(data.samples || []);
    } catch {
      setSamples([]);
    }
  }, []);

  const loadPresets = useCallback(async () => {
    try {
      const data = await apiFetch("/api/presets", { cache: "no-store" }).then(
        readJson<{ presets?: Preset[] }>
      );
      const list = data.presets || [];
      setPresets(list);
      setSelectedPresetIdState((cur) => (list.some((p) => p.id === cur) ? cur : ""));
    } catch {
      setPresets([]);
      setSelectedPresetIdState("");
    } finally {
      setPresetsLoaded(true);
    }
  }, []);

  const loadCatalog = useCallback(async () => {
    try {
      const data = await apiFetch("/api/modules", { cache: "no-store" }).then(
        readJson<{ ok?: boolean; modules?: CatalogModule[] }>
      );
      if (!data || !data.ok) return;
      const modules = data.modules || [];
      const meta: Record<string, CatalogMeta> = {};
      modules.forEach((mod) => {
        (mod.capabilities || []).forEach((cap) => {
          meta[cap.id] = { name: cap.name || "", desc: cap.description || "" };
        });
      });
      setCatalogModules(modules);
      setCatalogMeta(meta);
    } catch {
      /* fall back to local CAP_META */
    }
  }, []);

  const loadTasks = useCallback(async () => {
    try {
      const data = await apiFetch("/api/tasks", { cache: "no-store" }).then(
        readJson<{ tasks?: Task[] }>
      );
      setTasks(data.tasks || []);
      if (latest.current.view === "overview") {
        void loadOverview();
      }
    } catch {
      /* keep previous list */
    } finally {
      setTasksLoaded(true);
    }
  }, [loadOverview]);

  const loadResultRuns = useCallback(
    async (params?: {
      project_id?: string;
      status?: string;
      q?: string;
      page?: number;
      page_size?: number;
    }) => {
      const query = params ?? lastResultQueryRef.current;
      lastResultQueryRef.current = query;
      setResultRunsLoading(true);
      try {
        const search = new URLSearchParams();
        if (query.project_id) search.set("project_id", query.project_id);
        if (query.status) search.set("status", query.status);
        if (query.q) search.set("q", query.q);
        if (query.page) search.set("page", String(query.page));
        if (query.page_size) search.set("page_size", String(query.page_size));
        const suffix = search.toString() ? "?" + search.toString() : "";
        const data = await apiFetch("/api/task-runs" + suffix, { cache: "no-store" }).then(
          readJson<{ runs?: Run[]; total?: number; error?: string }>
        );
        if (data && data.error) throw new Error(data.error);
        setResultRuns(data.runs || []);
        setResultRunsTotal(Number(data.total) || 0);
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      } finally {
        setResultRunsLoading(false);
        setResultRunsLoaded(true);
      }
    },
    [showError]
  );

  const loadProjects = useCallback(async () => {
    try {
      const data = await apiFetch("/api/projects", { cache: "no-store" }).then(
        readJson<{ projects?: Project[] }>
      );
      const list = data.projects || [];
      setProjects(list);
      const cur = latest.current.currentProjectId;
      if (cur && !list.some((p) => p.id === cur)) {
        setCurrentProjectId(null);
        setSubPage(null);
        if (latest.current.view === "project") {
          setViewState("config");
          syncUrl(viewPath("config"), true);
        }
      }
      await loadTasks();
    } catch {
      /* offline: keep previous list */
    } finally {
      setProjectsLoaded(true);
    }
  }, [loadTasks, syncUrl]);

  const checkHealth = useCallback(
    async (silent = false) => {
      if (!silent) setHealthChecking(true);
      try {
        const data = await apiFetch("/api/health", { cache: "no-store", timeout: 8000 }).then(
          readJson<Health>
        );
        if (!data.ok) throw new Error(data.catalog_error || "服务报告异常");
        const recovered = !healthRef.current;
        healthRef.current = data;
        setHealth(data);
        if (data.settings) {
          setSettings(data.settings);
        } else {
          setSettings((prev) => ({
            ...prev,
            analysis_timeout_seconds:
              Number(data.analysis_timeout_seconds) || prev.analysis_timeout_seconds,
          }));
        }
        setHealthChecked(true);
        setHealthChecking(false);
        const sig = (data.registered_analyzers || []).join(",");
        if (sig !== analyzerSigRef.current) {
          analyzerSigRef.current = sig;
          setRegisteredAnalyzers(data.registered_analyzers || []);
          void loadCatalog();
        }
        if (recovered || !silent) {
          void loadSamples();
          void loadPresets();
          void loadProjects();
        }
        if (latest.current.view === "overview") void loadOverview();
      } catch {
        const wasOnline = !!healthRef.current;
        healthRef.current = null;
        setHealth(null);
        setHealthChecked(true);
        setHealthChecking(false);
        if (latest.current.view === "overview") setOverview(null);
        if (wasOnline && latest.current.running && !latest.current.cancelling) {
          showError("与本地服务的连接已断开，本次分析中断。");
          abortRef.current?.abort();
        }
      }
    },
    [loadCatalog, loadProjects, loadPresets, loadSamples, loadOverview, showError]
  );

  const loadStorageStats = useCallback(async () => {
    try {
      const data = await apiFetch("/api/settings", { cache: "no-store" }).then(
        readJson<{
          settings?: AppSettings;
          storage?: StorageStats;
        }>
      );
      if (data.settings) setSettings(data.settings);
      if (data.storage) setStorageStats(data.storage);
    } catch {
      /* 存储统计是辅助信息，失败时忽略 */
    }
  }, []);

  const saveSettings = useCallback(
    async (next: AppSettings) => {
      try {
        const params = new URLSearchParams();
        params.set("analysis_timeout_seconds", String(next.analysis_timeout_seconds));
        params.set("max_upload_mb", String(next.max_upload_mb));
        params.set("max_reports_kept", String(next.max_reports_kept));
        params.set("max_concurrent_analyses", String(next.max_concurrent_analyses));
        params.set("max_results_kept", String(next.max_results_kept));
        params.set("result_retention_days", String(next.result_retention_days));
        params.set("max_tasks_kept", String(next.max_tasks_kept));
        const data = await apiFetch("/api/settings?" + params.toString(), {
          method: "PATCH",
        }).then(
          readJson<{
            ok?: boolean;
            error?: string;
            settings?: AppSettings;
            storage?: StorageStats;
          }>
        );
        if (!data || !data.ok || !data.settings) {
          throw new Error((data && data.error) || "保存设置失败");
        }
        setSettings(data.settings);
        if (data.storage) setStorageStats(data.storage);
        setHealth((prev) =>
          prev
            ? {
                ...prev,
                analysis_timeout_seconds: data.settings!.analysis_timeout_seconds,
                settings: data.settings,
              }
            : prev
        );
        if (healthRef.current) {
          healthRef.current = {
            ...healthRef.current,
            analysis_timeout_seconds: data.settings.analysis_timeout_seconds,
            settings: data.settings,
          };
        }
        showSuccess("设置已保存");
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [showError, showSuccess]
  );

  /* ---------- style ---------- */

  useEffect(() => {
    const known = new Set(capPresets.map((p) => p.id));
    setCapabilities((prev) => {
      const next = prev.filter((id) => known.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [capPresets]);

  const setStyleName = useCallback((style: string) => {
    const next = isStyleName(style) ? style : "b";
    document.documentElement.dataset.style = next;
    try {
      window.localStorage.setItem("soinsight-console-style", next);
    } catch {
      /* ignore */
    }
    setStyleNameState(next);
  }, []);

  /* ---------- health polling ---------- */

  useEffect(() => {
    void checkHealth();
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      void checkHealth(true);
    }, HEALTH_POLL_MS);
    const onVisibility = () => {
      if (!document.hidden) void checkHealth(true);
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [checkHealth]);

  useEffect(() => {
    if (view === "overview" && health) void loadOverview();
  }, [view, health, loadOverview]);

  useEffect(() => {
    return () => {
      if (elapsedTimerRef.current !== null) window.clearInterval(elapsedTimerRef.current);
      if (progressTimerRef.current !== null) window.clearInterval(progressTimerRef.current);
      taskPollRefs.current.forEach((id) => window.clearInterval(id));
      taskPollRefs.current.clear();
    };
  }, []);

  /* ---------- view navigation ---------- */

  const closeTransientUi = useCallback(() => {
    setProjectModalOpen(false);
    setWizardOpen(false);
    setEditTarget(null);
    setConfirm(null);
    setPresetModal(null);
  }, []);

  const fallbackToProject = useCallback(() => {
    const projectId = latest.current.currentProjectId;
    if (projectId) {
      setViewState("project");
      syncUrl("/project/" + projectId, true);
    } else {
      setViewState("config");
      syncUrl(viewPath("config"), true);
    }
  }, [syncUrl]);

  const openProjectDetail = useCallback(
    (id: number) => {
      setCurrentProjectId(id);
      setTaskPage(1);
      setSubPage(null);
      closeTransientUi();
      setViewState("project");
      syncUrl("/project/" + id);
      window.scrollTo({ top: 0, behavior: "auto" });
    },
    [closeTransientUi, syncUrl]
  );

  const openTaskDetail = useCallback(
    async (id: number) => {
      closeTransientUi();
      setViewState("project");
      setTaskRunPage(1);
      syncUrl("/task/" + id);
      setSubPage({ taskId: id, runs: [], loading: true });
      try {
        const data = await apiFetch("/api/tasks/" + id, { cache: "no-store" }).then(
          readJson<{ task?: Task; error?: string }>
        );
        const task = data && data.task;
        if (!task) throw new Error((data && data.error) || "任务不存在");
        setCurrentProjectId(task.project_id);
        const runsData = await apiFetch("/api/tasks/" + id + "/runs", { cache: "no-store" }).then(
          readJson<{ runs?: Run[] }>
        );
        setSubPage({ taskId: id, task, runs: (runsData && runsData.runs) || [], loading: false });
      } catch (err) {
        setSubPage(null);
        showError(err && (err as Error).message ? (err as Error).message : String(err));
        fallbackToProject();
      }
    },
    [closeTransientUi, fallbackToProject, showError, syncUrl]
  );

  const backToProjects = useCallback(() => {
    setViewState("config");
    setSubPage(null);
    syncUrl(viewPath("config"));
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [syncUrl]);

  const backToProject = useCallback(() => {
    setSubPage(null);
    const projectId = latest.current.currentProjectId;
    syncUrl(projectId ? "/project/" + projectId : viewPath("config"));
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [syncUrl]);

  const showRunResult = useCallback(
    (run: Run) => {
      setResponse(run.result || null);
      setSummaryProjectName(run.project_name || "");
      setSummaryTaskName((run.task_name || "") + " · 实例 " + run.seq);
      setCurrentRun(run);
      setEmptyState(null);
      setActiveTabState("summary");
      setResultsMode("detail");
      setViewState("results");
      syncUrl("/run/" + run.id + "/result");
      window.scrollTo({ top: 0, behavior: "auto" });
    },
    [syncUrl]
  );

  const viewTaskRun = useCallback(
    async (runId: number) => {
      try {
        const data = await apiFetch("/api/task-runs/" + runId + "?summary=1", {
          cache: "no-store",
        }).then(readJson<{ run?: Run; error?: string }>);
        const run = data && data.run;
        if (!run) throw new Error((data && data.error) || "实例不存在");
        if (run.status === "running") {
          throw new Error("实例 " + run.seq + " 还在运行中，结束后才能查看结果");
        }
        if (!run.result) {
          throw new Error("实例 " + run.seq + " 没有可用的分析结果（结果文件可能已被清理）");
        }
        showRunResult(run);
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [showError, showRunResult]
  );

  const setView = useCallback(
    (name: ViewName) => {
      closeTransientUi();
      setViewState(name);
      if (name === "results") setResultsMode("list");
      syncUrl(viewPath(name));
      window.scrollTo({ top: 0, behavior: "auto" });
    },
    [closeTransientUi, syncUrl]
  );

  const applyRoute = useCallback(async () => {
    const route = parseRoute(window.location.pathname);
    const canonical = routePath(route);
    if (window.location.pathname !== canonical) {
      window.history.replaceState(null, "", canonical);
    }
    if (route.kind === "view") {
      if (route.view === "results") {
        closeTransientUi();
        setViewState("results");
        setResultsMode("list");
        window.scrollTo({ top: 0, behavior: "auto" });
        return;
      }
      setView(route.view);
      return;
    }
    if (route.kind === "project") {
      openProjectDetail(route.id);
      return;
    }
    if (route.kind === "task") {
      await openTaskDetail(route.id);
      return;
    }
    await viewTaskRun(route.id);
  }, [closeTransientUi, openProjectDetail, openTaskDetail, setView, viewTaskRun]);

  useEffect(() => {
    void applyRoute();
    const onPopState = () => {
      void applyRoute();
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [applyRoute]);

  /* ---------- project / task CRUD ---------- */

  const createProject = useCallback(
    async (name: string, description: string, version: string) => {
      try {
        const data = await apiFetch(
          "/api/projects?name=" + encodeURIComponent(name) +
            "&description=" + encodeURIComponent(description) +
            "&version=" + encodeURIComponent(version),
          { method: "POST" }
        ).then(readJson<{ ok?: boolean; error?: string; project: Project }>);
        if (!data || !data.ok) throw new Error((data && data.error) || "创建项目失败");
        setProjectModalOpen(false);
        showSuccess("项目「" + data.project.name + "」已创建");
        setCurrentProjectId(data.project.id);
        await loadProjects();
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [loadProjects, showError, showSuccess]
  );

  const openEditModal = useCallback((kind: "project" | "task", obj: Project | Task) => {
    setEditTarget({
      kind,
      id: obj.id,
      name: obj.name,
      description: obj.description || "",
      version: kind === "project" ? String((obj as Project).version || "") : undefined,
    });
  }, []);

  const closeEditModal = useCallback(() => setEditTarget(null), []);

  const saveEdit = useCallback(
    async (name: string, description: string, version?: string) => {
      const targetEdit = editTarget;
      if (!targetEdit) return;
      try {
        const base = targetEdit.kind === "project" ? "/api/projects/" : "/api/tasks/";
        let url =
          base +
          targetEdit.id +
          "?name=" +
          encodeURIComponent(name) +
          "&description=" +
          encodeURIComponent(description);
        if (targetEdit.kind === "project") {
          url += "&version=" + encodeURIComponent(version || "");
        }
        const data = await apiFetch(url, { method: "PATCH" }).then(
          readJson<{ ok?: boolean; error?: string }>
        );
        if (!data || !data.ok) throw new Error((data && data.error) || "保存失败");
        setEditTarget(null);
        showSuccess(targetEdit.kind === "project" ? "项目已保存" : "任务已保存");
        await loadProjects();
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [editTarget, loadProjects, showError, showSuccess]
  );

  const requestDeleteProject = useCallback(
    (project: Project) => {
      openConfirm(
        "删除项目",
        "确定删除项目「" +
          project.name +
          "」吗？其下全部 " +
          project.task_count +
          " 个任务及分析结果会一并删除，此操作不可撤销。",
        () => {
          void (async () => {
            try {
              const data = await apiFetch("/api/projects/" + project.id, { method: "DELETE" }).then(
                readJson<{ ok?: boolean; error?: string }>
              );
              if (!data || !data.ok) throw new Error((data && data.error) || "删除项目失败");
              showSuccess("项目「" + project.name + "」已删除");
              setProjectPage((p) => (p > 1 ? p - 1 : p));
              await loadProjects();
            } catch (err) {
              showError(err && (err as Error).message ? (err as Error).message : String(err));
            }
          })();
        }
      );
    },
    [loadProjects, openConfirm, showError, showSuccess]
  );

  const requestDeleteTask = useCallback(
    (task: Task) => {
      openConfirm(
        "删除任务",
        "确定删除任务「" + task.name + "」吗？其分析结果会一并删除，此操作不可撤销。",
        () => {
          void (async () => {
            try {
              const data = await apiFetch("/api/tasks/" + task.id, { method: "DELETE" }).then(
                readJson<{ ok?: boolean; error?: string }>
              );
              if (!data || !data.ok) throw new Error((data && data.error) || "删除任务失败");
              showSuccess("任务「" + task.name + "」已删除");
              setTaskPage((p) => (p > 1 ? p - 1 : p));
              setHistoryPage((p) => (p > 1 ? p - 1 : p));
              if (subPage && subPage.taskId === task.id) {
                setSubPage(null);
                const projectId = latest.current.currentProjectId;
                if (projectId) {
                  syncUrl("/project/" + projectId, true);
                } else {
                  setViewState("config");
                  syncUrl(viewPath("config"), true);
                }
              }
              await loadProjects();
            } catch (err) {
              showError(err && (err as Error).message ? (err as Error).message : String(err));
            }
          })();
        }
      );
    },
    [loadProjects, openConfirm, showError, showSuccess, subPage, syncUrl]
  );

  /* ---------- task wizard / target ---------- */

  const openTaskModal = useCallback(() => {
    if (!latest.current.currentProjectId) {
      showError("请先进入某个项目的详情页，再创建任务");
      return;
    }
    setWizardOpen(true);
    setWizardStep(1);
    void loadPresets();
  }, [loadPresets, showError]);

  const closeTaskModal = useCallback(() => setWizardOpen(false), []);

  const useSelectedSample = useCallback((index: number) => {
    const sample = latest.current ? samples[index] : undefined;
    if (!sample) return;
    setUploadTargetsState([]);
    setTarget({ kind: "sample", name: sample.name, size: sample.size, path: sample.path });
    fillTargetNames(sample.name);
  }, [samples, fillTargetNames]);

  const useTypedPath = useCallback(() => {
    const value = latest.current.pathValue.trim();
    if (!value) return;
    const defaultName = targetNameFromPath(value);
    setUploadTargetsState([]);
    setTarget({
      kind: "path",
      name: defaultName,
      size: null,
      path: value,
    });
    fillTargetNames(defaultName);
  }, [fillTargetNames]);

  const detectUploadTypes = useCallback((items: Target[]) => {
    items.forEach((item) => {
      const file = item.file;
      if (!file) return;
      void detectBinaryKind(file)
        .then((kind) => {
          setUploadTargetsState((prev) =>
            prev.map((entry) =>
              entry.file === file
                ? { ...entry, detectedType: kind, typeChecking: false }
                : entry
            )
          );
          setTarget((prev) =>
            prev && prev.file === file
              ? { ...prev, detectedType: kind, typeChecking: false }
              : prev
          );
        })
        .catch(() => {
          setUploadTargetsState((prev) =>
            prev.map((entry) =>
              entry.file === file
                ? { ...entry, detectedType: "unknown", typeChecking: false }
                : entry
            )
          );
          setTarget((prev) =>
            prev && prev.file === file
              ? { ...prev, detectedType: "unknown", typeChecking: false }
              : prev
          );
        });
    });
  }, []);

  const setUploadTargets = useCallback(
    (files: File[]) => {
      const items: Target[] = files.map((file) => ({
        kind: "upload",
        name: file.name,
        size: file.size,
        file,
        detectedType: "unknown",
        typeChecking: true,
      }));
      setUploadTargetsState(items);
      if (items.length === 1) {
        setTarget(items[0]);
        targetNameAutoRef.current = true;
        setTargetName(items[0].name);
      } else {
        setTarget(null);
        if (items.length > 1) {
          targetNameAutoRef.current = true;
          setTargetName("");
        }
      }
      if (items.length) detectUploadTypes(items);
    },
    [detectUploadTypes]
  );

  const setUploadTarget = useCallback(
    (file: File) => setUploadTargets([file]),
    [setUploadTargets]
  );

  const removeUploadTarget = useCallback((index: number) => {
    const next = latest.current.uploadTargets.filter((_, i) => i !== index);
    setUploadTargetsState(next);
    if (next.length === 1) {
      setTarget(next[0]);
      targetNameAutoRef.current = true;
      setTargetName(next[0].name);
    } else if (next.length === 0) {
      setTarget(null);
      targetNameAutoRef.current = true;
      setTargetName("");
    } else {
      setTarget(null);
    }
  }, []);

  const clearTarget = useCallback(() => {
    setTarget(null);
    setUploadTargetsState([]);
    targetNameAutoRef.current = true;
    setTargetName("");
  }, []);

  /* ---------- capabilities ---------- */

  const toggleCapability = useCallback((id: string) => {
    setCapabilities((prev) =>
      prev.indexOf(id) >= 0 ? prev.filter((x) => x !== id) : [...prev, id]
    );
  }, []);

  const toggleScan = useCallback(() => {
    setMode((prev) => (prev === "scan" ? "multi" : "scan"));
  }, []);

  const toggleGroup = useCallback((key: string) => {
    const items = latest.current.capPresets.filter((p) => groupOf(p.id) === key);
    if (!items.length) return;
    const allSelected = items.every((p) => latest.current.capabilities.indexOf(p.id) >= 0);
    setCapabilities((prev) => {
      const next = prev.slice();
      items.forEach((p) => {
        const index = next.indexOf(p.id);
        if (allSelected && index >= 0) next.splice(index, 1);
        else if (!allSelected && index < 0) next.push(p.id);
      });
      return next;
    });
    setMode((prev) => (prev === "scan" ? "multi" : prev));
  }, []);

  const selectAllCapabilities = useCallback(() => {
    setCapabilities(latest.current.capPresets.map((p) => p.id));
    setMode("multi");
  }, []);

  const clearCapabilities = useCallback(() => {
    setCapabilities([]);
    setMode("multi");
  }, []);

  const setSelectedPresetId = useCallback((id: string) => setSelectedPresetIdState(id), []);

  const selectedPreset = useCallback((): Preset | null => {
    const id = latest.current.selectedPresetId;
    if (!id) return null;
    return latest.current.presets.filter((p) => p.id === id)[0] || null;
  }, []);

  const applySelectedPreset = useCallback(() => {
    const preset = selectedPreset();
    if (!preset) return;
    const known = latest.current.capPresets.map((p) => p.id);
    const usable = (preset.capabilities || []).filter((id) => known.indexOf(id) >= 0);
    setMode(preset.mode === "scan" ? "scan" : "multi");
    setCapabilities(usable);
    const missing = (preset.capabilities || []).length - usable.length;
    showSuccess(
      "已套用预置「" +
        preset.name +
        "」：共 " +
        usable.length +
        " 项" +
        (missing > 0 ? "（" + missing + " 项当前服务端不可用，已跳过）" : "")
    );
  }, [selectedPreset, showSuccess]);

  const saveCurrentPreset = useCallback(
    async (name: string) => {
      const trimmed = name.trim();
      if (!trimmed) {
        showError("请先填写预置名称");
        return;
      }
      if (latest.current.mode !== "scan" && !latest.current.capabilities.length) {
        showError("请至少勾选一项分析能力后再保存预置");
        return;
      }
      try {
        const params = new URLSearchParams();
        params.set("name", trimmed);
        params.set("mode", latest.current.mode);
        if (latest.current.mode !== "scan") {
          params.set("capabilities", latest.current.capabilities.join(","));
        }
        const data = await apiFetch("/api/presets?" + params.toString(), { method: "POST" }).then(
          readJson<{ ok?: boolean; error?: string; preset: Preset }>
        );
        if (!data || !data.ok) throw new Error((data && data.error) || "保存预置失败");
        await loadPresets();
        setSelectedPresetIdState(data.preset.id);
        showSuccess("预置「" + data.preset.name + "」已保存");
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [loadPresets, showError, showSuccess]
  );

  const deleteSelectedPreset = useCallback(() => {
    const preset = selectedPreset();
    if (!preset) return;
    openConfirm("删除预置", "确定删除预置分析脚本「" + preset.name + "」吗？", () => {
      void (async () => {
        try {
          const data = await apiFetch("/api/presets/" + encodeURIComponent(preset.id), {
            method: "DELETE",
          }).then(readJson<{ ok?: boolean; error?: string }>);
          if (!data || !data.ok) throw new Error((data && data.error) || "删除预置失败");
          showSuccess("预置「" + preset.name + "」已删除");
          setSelectedPresetIdState("");
          await loadPresets();
        } catch (err) {
          showError(err && (err as Error).message ? (err as Error).message : String(err));
        }
      })();
    });
  }, [loadPresets, openConfirm, selectedPreset, showError, showSuccess]);

  /* ---------- preset admin ---------- */

  const openPresetModal = useCallback((preset: Preset | null) => {
    setPresetModal(preset ? { mode: "edit", preset } : { mode: "new" });
  }, []);

  const openTaskCapsEditor = useCallback((task: Task) => {
    setPresetModal({ mode: "task", task });
  }, []);

  const closePresetModal = useCallback(() => setPresetModal(null), []);

  const savePreset = useCallback(
    async ({
      editingId,
      name,
      mode: presetMode,
      capabilities: caps,
    }: {
      editingId: string | null;
      name: string;
      mode: string;
      capabilities: string[];
    }) => {
      const trimmed = name.trim();
      if (!trimmed) {
        showError("请填写脚本名称");
        return;
      }
      const finalMode = presetMode === "scan" ? "scan" : "multi";
      if (finalMode !== "scan" && !caps.length) {
        showError("请至少勾选一项分析项");
        return;
      }
      try {
        const params = new URLSearchParams();
        params.set("name", trimmed);
        params.set("mode", finalMode);
        if (finalMode !== "scan") params.set("capabilities", caps.join(","));
        const url = editingId
          ? "/api/presets/" + encodeURIComponent(editingId) + "?" + params.toString()
          : "/api/presets?" + params.toString();
        const data = await apiFetch(url, { method: editingId ? "PATCH" : "POST" }).then(
          readJson<{ ok?: boolean; error?: string }>
        );
        if (!data || !data.ok) throw new Error((data && data.error) || "保存脚本失败");
        setPresetModal(null);
        showSuccess(editingId ? "脚本「" + trimmed + "」已更新" : "脚本「" + trimmed + "」已创建");
        await loadPresets();
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [loadPresets, showError, showSuccess]
  );

  const saveTaskCaps = useCallback(
    async (taskId: number, taskMode: string, caps: string[]) => {
      const finalMode = taskMode === "scan" ? "scan" : "multi";
      if (finalMode !== "scan" && !caps.length) {
        showError("请至少勾选一项分析项");
        return;
      }
      try {
        const params = new URLSearchParams();
        params.set("mode", finalMode);
        if (finalMode === "multi") params.set("capabilities", caps.join(","));
        const data = await apiFetch("/api/tasks/" + taskId + "?" + params.toString(), {
          method: "PATCH",
        }).then(readJson<{ ok?: boolean; error?: string }>);
        if (!data || !data.ok) throw new Error((data && data.error) || "保存分析项失败");
        setPresetModal(null);
        showSuccess("分析项已更新，下一次运行将按新配置执行");
        await openTaskDetail(taskId);
        await loadProjects();
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [loadProjects, openTaskDetail, showError, showSuccess]
  );

  const requestDeletePreset = useCallback(
    (preset: Preset) => {
      openConfirm("删除脚本", "确定删除分析脚本「" + preset.name + "」吗？", () => {
        void (async () => {
          try {
            const data = await apiFetch("/api/presets/" + encodeURIComponent(preset.id), {
              method: "DELETE",
            }).then(readJson<{ ok?: boolean; error?: string }>);
            if (!data || !data.ok) throw new Error((data && data.error) || "删除脚本失败");
            showSuccess("脚本「" + preset.name + "」已删除");
            await loadPresets();
          } catch (err) {
            showError(err && (err as Error).message ? (err as Error).message : String(err));
          }
        })();
      });
    },
    [loadPresets, openConfirm, showError, showSuccess]
  );

  /* ---------- analyze ---------- */

  const closeElapsedTimer = useCallback(() => {
    if (elapsedTimerRef.current !== null) {
      window.clearInterval(elapsedTimerRef.current);
      elapsedTimerRef.current = null;
    }
  }, []);

  const runAnalysis = useCallback(async () => {
    const cur = latest.current;
    const targets = cur.uploadTargets.length
      ? cur.uploadTargets
      : cur.target
      ? [cur.target]
      : [];
    if (cur.running || !targets.length) return;
    const isBatch = targets.length > 1;
    if (!isBatch && !cur.targetName.trim()) {
      showError("请填写目标名称");
      return;
    }
    if (cur.mode !== "scan" && !cur.capabilities.length) return;
    if (!cur.currentProjectId) {
      showError("请先进入某个项目的详情页，再创建任务");
      return;
    }
    setWizardOpen(false);
    setResponse(null);
    setCurrentRun(null);
    setActiveTabState("summary");
    setEmptyState({ kind: "running" });
    setRunning(true);
    setCancelling(false);
    setElapsed(0);
    batchCancelledRef.current = false;
    const project = cur.projects.filter((p) => p.id === cur.currentProjectId)[0];
    const first = targets[0];
    const stageLabel =
      (project ? project.name + "：" : "") +
      (cur.mode === "scan"
        ? "全量分析（basic + advanced + security）"
        : "自定义分析项：" + cur.capabilities.length + " 项");
    setProgress({
      targetName: first.name,
      targetSize: first.size,
      stage: stageLabel,
      targetIndex: 1,
      targetTotal: targets.length,
      current: "",
      completed: 0,
      total: 0,
      finished: [],
    });
    setResultsMode("detail");
    setViewState("results");
    syncUrl(viewPath("results"));
    window.scrollTo({ top: 0, behavior: "auto" });

    closeElapsedTimer();
    if (progressTimerRef.current !== null) {
      window.clearInterval(progressTimerRef.current);
      progressTimerRef.current = null;
    }
    const startedAt = performance.now();
    elapsedTimerRef.current = window.setInterval(() => {
      setElapsed((performance.now() - startedAt) / 1000);
    }, 100);

    const pollProgress = async () => {
      try {
        const data = await apiFetch("/api/progress", {
          cache: "no-store",
          timeout: 5000,
        }).then(
          readJson<{ running?: boolean; progress?: Record<string, unknown> | null }>
        );
        const p = data && data.progress;
        if (!p) return;
        setProgress((prev) => {
          if (!prev) return prev;
          const finished = Array.isArray(p.finished)
            ? (p.finished as { analyzer_id: string; status: string; line?: string }[])
            : prev.finished;
          return {
            ...prev,
            current: typeof p.current === "string" ? p.current : prev.current,
            stage: typeof p.stage === "string" && p.stage ? p.stage : prev.stage,
            completed:
              typeof p.completed === "number" ? p.completed : prev.completed,
            total: typeof p.total === "number" && p.total > 0 ? p.total : prev.total,
            finished,
          };
        });
      } catch {
        /* progress polling is best-effort */
      }
    };
    progressTimerRef.current = window.setInterval(() => {
      void pollProgress();
    }, 250);

    let lastResponseData: AnalyzeResponse | null = null;
    let lastError = "";
    let successCount = 0;
    let failureCount = 0;
    let cancelled = false;
    try {
      for (let index = 0; index < targets.length; index += 1) {
        if (batchCancelledRef.current) {
          cancelled = true;
          break;
        }
        const item = targets[index];
        const taskName = isBatch ? item.name : cur.targetName.trim();
        setProgress({
          targetName: item.name,
          targetSize: item.size,
          stage: stageLabel,
          targetIndex: index + 1,
          targetTotal: targets.length,
          current: "",
          completed: 0,
          total: 0,
          finished: [],
        });
        const params = new URLSearchParams();
        params.set("mode", cur.mode);
        params.set("project_id", String(cur.currentProjectId));
        params.set("task_name", taskName);
        params.set("task_description", cur.taskDescription.trim());
        if (cur.mode === "scan") params.set("modules", "basic,advanced,security");
        else params.set("capabilities", cur.capabilities.join(","));

        const headers: Record<string, string> = {};
        let body: BodyInit | undefined;
        if (item.kind === "upload" && item.file) {
          body = item.file;
          headers["X-Filename"] = item.name;
        } else {
          params.set("path", item.path || "");
          if (cur.include) params.set("include", cur.include);
          if (cur.exclude) params.set("exclude", cur.exclude);
        }

        const controller = new AbortController();
        abortRef.current = controller;
        try {
          const resp = await apiFetch("/api/analyze?" + params.toString(), {
            method: "POST",
            headers,
            body,
            signal: controller.signal,
            timeout: (timeoutRef.current + 30) * 1000,
          });
          const data = await readJson<AnalyzeResponse & { stderr_tail?: string }>(resp);
          if (!data.ok && !data.payload) {
            const detail = [data.error || "HTTP " + resp.status];
            if (data.stderr_tail) detail.push("—— 子进程输出 ——\n" + data.stderr_tail.trim());
            throw new Error(detail.join("\n"));
          }
          lastResponseData = data;
          successCount += 1;
          if (!isBatch) {
            setResponse(data);
            setSummaryProjectName(project ? project.name : "");
            setSummaryTaskName(taskName);
            setCurrentRun(null);
            setEmptyState(null);
            setActiveTabState("summary");
          }
        } catch (err) {
          const message =
            err && (err as Error).message ? (err as Error).message : String(err);
          if (message.indexOf("已取消") >= 0) {
            cancelled = true;
            lastError = message;
            break;
          }
          failureCount += 1;
          lastError = message;
          if (!isBatch) throw err;
        } finally {
          abortRef.current = null;
        }
      }

      if (isBatch) {
        if (lastResponseData && successCount > 0) {
          setResponse(lastResponseData);
          setSummaryProjectName(project ? project.name : "");
          setSummaryTaskName("批量任务（成功 " + successCount + " 个）");
          setCurrentRun(null);
          setEmptyState(null);
          setActiveTabState("summary");
        }
        if (cancelled || batchCancelledRef.current) {
          showNotice("已停止批量分析");
          if (!lastResponseData) setEmptyState({ kind: "notice" });
        } else if (failureCount > 0 && successCount > 0) {
          showNotice(
            "批量任务完成：成功 " + successCount + " 个，失败 " + failureCount + " 个"
          );
        } else if (failureCount > 0) {
          showError(lastError || "批量分析失败");
          setEmptyState({ kind: "error", message: lastError });
        } else {
          showSuccess("批量任务完成：成功 " + successCount + " 个");
        }
        void loadProjects();
        void loadResultRuns();
      } else if (successCount > 0) {
        void loadProjects();
        void loadResultRuns();
      }
    } catch (err) {
      const message =
        err && (err as Error).message ? (err as Error).message : String(err);
      if (message.indexOf("已取消") >= 0) {
        showNotice("已停止本次分析，服务端子进程已终止。");
        setEmptyState({ kind: "notice" });
      } else {
        showError(message);
        setEmptyState({ kind: "error", message });
      }
    } finally {
      closeElapsedTimer();
      if (progressTimerRef.current !== null) {
        window.clearInterval(progressTimerRef.current);
        progressTimerRef.current = null;
      }
      abortRef.current = null;
      setProgress(null);
      setRunning(false);
      setCancelling(false);
      setElapsed(0);
      setTaskDescription("");
      batchCancelledRef.current = false;
    }
  }, [closeElapsedTimer, loadProjects, loadResultRuns, showError, showNotice, showSuccess, syncUrl]);

  const cancelRun = useCallback(async () => {
    if (!latest.current.running || latest.current.cancelling) return;
    setCancelling(true);
    batchCancelledRef.current = true;
    try {
      const data = await apiFetch("/api/cancel", { method: "POST" }).then(
        readJson<{ cancelled?: boolean }>
      );
      if (!data || !data.cancelled) {
        showNotice("分析已结束，正在收尾…");
      }
    } catch {
      abortRef.current?.abort();
    }
  }, [showNotice]);

  const runTaskNow = useCallback(
    async (task: Task) => {
      if (latest.current.taskRunBusy) {
        showError("正在提交运行请求，请稍候");
        return;
      }
      setTaskRunBusy(true);
      try {
        const data = await apiFetch("/api/tasks/" + task.id + "/run", {
          method: "POST",
          timeout: 30000,
        }).then(readJson<{ ok?: boolean; error?: string; run: Run }>);
        if (!data || !data.ok) throw new Error((data && data.error) || "启动失败");
        const run = data.run;
        showNotice("实例 " + run.seq + " 已加入分析队列");
        await loadProjects();
        await openTaskDetail(task.id);
        const pollId = window.setInterval(async () => {
          try {
            const r = await apiFetch("/api/task-runs/" + run.id, {
              cache: "no-store",
              timeout: 10000,
            }).then(readJson<{ ok?: boolean; error?: string; run?: Run }>);
            if (!r || r.ok === false || !r.run) {
              window.clearInterval(pollId);
              taskPollRefs.current.delete(pollId);
              showNotice("实例 " + run.seq + " 已被删除或不存在，已停止刷新");
              await loadProjects();
              if (latest.current.subPage?.taskId === task.id) {
                await openTaskDetail(task.id);
              }
              return;
            }
            const cur = r.run;
            if (cur.status === "running") return;
            window.clearInterval(pollId);
            taskPollRefs.current.delete(pollId);
            const cancelled = (cur.error_message || "").indexOf("取消") >= 0;
            if (cancelled) {
              showNotice("实例 " + cur.seq + " 已取消");
            } else {
              showSuccess(
                "实例 " + cur.seq + " 已完成：" + (cur.status === "success" ? "成功" : "失败")
              );
            }
            await loadProjects();
            if (latest.current.subPage?.taskId === task.id) {
              await openTaskDetail(task.id);
            }
            void loadResultRuns();
          } catch {
            /* single poll failure is fine */
          }
        }, 1500);
        taskPollRefs.current.add(pollId);
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      } finally {
        setTaskRunBusy(false);
      }
    },
    [loadProjects, loadResultRuns, openTaskDetail, showError, showNotice, showSuccess]
  );

  /** 按任务 id 重跑（结果页「重新运行」用）：先取任务详情，再用同一配置跑一次。 */
  const runTaskById = useCallback(
    async (taskId: number) => {
      try {
        const data = await apiFetch("/api/tasks/" + taskId, { cache: "no-store" }).then(
          readJson<{ task?: Task; error?: string }>
        );
        const task = data && data.task;
        if (!task) throw new Error((data && data.error) || "任务不存在");
        await runTaskNow(task);
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [runTaskNow, showError]
  );

  const requestDeleteRun = useCallback(
    (run: Run) => {
      openConfirm("删除实例", "确定删除这个运行实例吗？实例的结果将一并删除。", () => {
        void (async () => {
          try {
            const data = await apiFetch("/api/task-runs/" + run.id, { method: "DELETE" }).then(
              readJson<{ ok?: boolean; error?: string }>
            );
            if (!data || !data.ok) throw new Error((data && data.error) || "删除实例失败");
            showSuccess("实例已删除");
            if (latest.current.currentRun?.id === run.id) {
              setResponse(null);
              setCurrentRun(null);
              setEmptyState({ kind: "idle" });
            }
            setResultRuns((prev) => prev.filter((item) => item.id !== run.id));
            setResultRunsTotal((prev) => Math.max(0, prev - 1));
            void loadResultRuns();
            void loadProjects();
            const sub = subPage;
            if (sub) await openTaskDetail(sub.taskId);
          } catch (err) {
            showError(err && (err as Error).message ? (err as Error).message : String(err));
          }
        })();
      });
    },
    [loadProjects, loadResultRuns, openConfirm, openTaskDetail, showError, showSuccess, subPage]
  );

  const cancelTaskRun = useCallback(
    async (runId: number) => {
      try {
        const data = await apiFetch("/api/task-runs/" + runId + "/cancel", {
          method: "POST",
          timeout: 10000,
        }).then(readJson<{ ok?: boolean; error?: string; cancelled?: boolean }>);
        if (!data || !data.ok) {
          throw new Error((data && data.error) || "取消运行失败");
        }
        showNotice("已请求取消运行实例");
        await loadProjects();
        const currentSub = latest.current.subPage;
        if (currentSub) await openTaskDetail(currentSub.taskId);
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [loadProjects, openTaskDetail, showError, showNotice]
  );

  const setActiveTab = useCallback((tab: string) => setActiveTabState(tab), []);

  const store: ConsoleStore = {
    health,
    healthChecked,
    healthChecking,
    samples,
    presets,
    projects,
    projectsLoaded,
    tasks,
    tasksLoaded,
    presetsLoaded,
    overview,
    catalogModules,
    catalogMeta,
    capPresets,
    view,
    currentProjectId,
    projectQuery,
    projectPage,
    taskPage,
    historyPage,
    taskRunPage,
    subPage,
    target,
    uploadTargets,
    mode,
    capabilities,
    include,
    exclude,
    pathValue,
    targetName,
    taskDescription,
    wizardOpen,
    wizardStep,
    projectModalOpen,
    editTarget,
    confirm,
    presetModal,
    toasts,
    running,
    cancelling,
    elapsed,
    progress,
    response,
    currentRun,
    resultsMode,
    resultRuns,
    resultRunsTotal,
    resultRunsLoading,
    resultRunsLoaded,
    activeTab,
    summaryProjectName,
    summaryTaskName,
    emptyState,
    selectedPresetId,
    taskRunBusy,
    styleName,
    settings,
    storageStats,
    ovProjectsRange,
    ovRecentRange,
    ovProjectsPage,
    ovRecentPage,
    setView,
    checkHealth,
    loadProjects,
    loadTasks,
    loadOverview,
    loadPresets,
    loadSamples,
    loadResultRuns,
    saveSettings,
    loadStorageStats,
    setProjectQuery,
    setProjectPage,
    setTaskPage,
    setHistoryPage,
    setTaskRunPage,
    setOvProjectsRange,
    setOvRecentRange,
    setOvProjectsPage,
    setOvRecentPage,
    openProjectDetail,
    openTaskDetail,
    backToProjects,
    backToProject,
    viewTaskRun,
    openProjectModal: () => setProjectModalOpen(true),
    closeProjectModal: () => setProjectModalOpen(false),
    createProject,
    openEditModal,
    closeEditModal,
    saveEdit,
    requestDeleteProject,
    requestDeleteTask,
    openTaskModal,
    closeTaskModal,
    setWizardStep,
    setTaskDescription,
    setTargetName: setTargetNameSafe,
    setPathValue,
    setInclude,
    setExclude,
    setUploadTarget,
    setUploadTargets,
    removeUploadTarget,
    useSelectedSample,
    useTypedPath,
    clearTarget,
    toggleCapability,
    toggleScan,
    toggleGroup,
    selectAllCapabilities,
    clearCapabilities,
    setSelectedPresetId,
    applySelectedPreset,
    saveCurrentPreset,
    deleteSelectedPreset,
    openPresetModal,
    openTaskCapsEditor,
    closePresetModal,
    savePreset,
    saveTaskCaps,
    requestDeletePreset,
    runAnalysis,
    cancelRun,
    runTaskNow,
    runTaskById,
    requestDeleteRun,
    cancelTaskRun,
    setActiveTab,
    openConfirm,
    closeConfirm,
    confirmOk,
    showError,
    showNotice,
    showSuccess,
    setStyleName,
  };

  return <ConsoleContext.Provider value={store}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleStore {
  const store = useContext(ConsoleContext);
  if (!store) throw new Error("useConsole must be used inside ConsoleProvider");
  return store;
}
