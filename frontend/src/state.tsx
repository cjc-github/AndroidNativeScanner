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
import type {
  AnalyzeResponse,
  CatalogMeta,
  CatalogModule,
  Health,
  Overview,
  Preset,
  Project,
  Run,
  Sample,
  Task,
  Toast,
  ToastKind,
  Target,
  ViewName,
} from "./shared/types";
import type { CapPreset } from "./components/CapabilityTree";

export interface EditTarget {
  kind: "project" | "task";
  id: number;
  name: string;
  description?: string;
  version?: string;
}

export interface PresetModalState {
  mode: "new" | "edit" | "task";
  preset?: Preset;
  task?: Task;
}

export interface ConfirmState {
  title: string;
  message: string;
  okText: string;
  action: () => void;
}

export interface SubPage {
  taskId: number;
  task?: Task;
  runs: Run[];
  loading: boolean;
}

export interface ProgressInfo {
  targetName: string;
  targetSize: number | null;
  stage: string;
}

export interface EmptyState {
  kind: "idle" | "running" | "error" | "notice";
  message?: string;
}

interface LatestState {
  health: Health | null;
  view: ViewName;
  currentProjectId: number | null;
  projects: Project[];
  tasks: Task[];
  presets: Preset[];
  capPresets: CapPreset[];
  target: Target | null;
  mode: string;
  capabilities: string[];
  include: string;
  exclude: string;
  pathValue: string;
  targetName: string;
  taskName: string;
  taskDescription: string;
  running: boolean;
  cancelling: boolean;
  timeout: number;
  response: AnalyzeResponse | null;
  selectedPresetId: string;
  taskRunBusy: boolean;
  currentRun: Run | null;
}

interface ConsoleStore {
  health: Health | null;
  healthChecked: boolean;
  healthChecking: boolean;
  samples: Sample[];
  presets: Preset[];
  projects: Project[];
  projectsLoaded: boolean;
  tasks: Task[];
  tasksLoaded: boolean;
  presetsLoaded: boolean;
  pageSize: number;
  setPageSize: (size: number) => void;
  overview: Overview | null;
  catalogModules: CatalogModule[];
  catalogMeta: Record<string, CatalogMeta>;
  capPresets: CapPreset[];
  view: ViewName;
  currentProjectId: number | null;
  projectQuery: string;
  projectPage: number;
  taskPage: number;
  historyPage: number;
  taskRunPage: number;
  subPage: SubPage | null;
  subRun: Run | null;
  target: Target | null;
  mode: string;
  capabilities: string[];
  include: string;
  exclude: string;
  pathValue: string;
  targetName: string;
  taskName: string;
  taskDescription: string;
  wizardOpen: boolean;
  wizardStep: number;
  projectModalOpen: boolean;
  editTarget: EditTarget | null;
  confirm: ConfirmState | null;
  presetModal: PresetModalState | null;
  toasts: Toast[];
  running: boolean;
  cancelling: boolean;
  elapsed: number;
  progress: ProgressInfo | null;
  response: AnalyzeResponse | null;
  currentRun: Run | null;
  activeTab: string;
  summaryProjectName: string;
  summaryTaskName: string;
  emptyState: EmptyState | null;
  selectedPresetId: string;
  taskRunBusy: boolean;
  styleName: string;
  ovProjectsRange: string;
  ovRecentRange: string;
  ovProjectsPage: number;
  ovRecentPage: number;

  setView: (name: ViewName) => void;
  checkHealth: (silent?: boolean) => Promise<void>;
  loadProjects: () => Promise<void>;
  loadTasks: () => Promise<void>;
  loadOverview: () => Promise<void>;
  loadPresets: () => Promise<void>;
  loadSamples: () => Promise<void>;
  setProjectQuery: (q: string) => void;
  setProjectPage: (p: number) => void;
  setTaskPage: (p: number) => void;
  setHistoryPage: (p: number) => void;
  setTaskRunPage: (p: number) => void;
  setOvProjectsRange: (v: string) => void;
  setOvRecentRange: (v: string) => void;
  setOvProjectsPage: (p: number) => void;
  setOvRecentPage: (p: number) => void;

  openProjectDetail: (id: number) => void;
  openTaskDetail: (id: number) => void;
  openRunPage: (run: Run) => void;
  backToProjects: () => void;
  backToProject: () => void;
  backToTask: () => void;
  viewTaskRun: (runId: number) => Promise<void>;

  openProjectModal: () => void;
  closeProjectModal: () => void;
  createProject: (name: string, description: string, version: string) => Promise<void>;
  openEditModal: (kind: "project" | "task", obj: Project | Task) => void;
  closeEditModal: () => void;
  saveEdit: (name: string, description: string, version?: string) => Promise<void>;
  requestDeleteProject: (project: Project) => void;
  requestDeleteTask: (task: Task) => void;

  openTaskModal: () => void;
  closeTaskModal: () => void;
  setWizardStep: (step: number) => void;
  setTaskName: (v: string) => void;
  setTaskDescription: (v: string) => void;
  setTargetName: (v: string) => void;
  setPathValue: (v: string) => void;
  setInclude: (v: string) => void;
  setExclude: (v: string) => void;
  setUploadTarget: (file: File) => void;
  useSelectedSample: (index: number) => void;
  useTypedPath: () => void;
  clearTarget: () => void;

  toggleCapability: (id: string) => void;
  toggleScan: () => void;
  toggleGroup: (key: string) => void;
  selectAllCapabilities: () => void;
  clearCapabilities: () => void;
  setSelectedPresetId: (id: string) => void;
  applySelectedPreset: () => void;
  saveCurrentPreset: (name: string) => Promise<void>;
  deleteSelectedPreset: () => void;

  openPresetModal: (preset: Preset | null) => void;
  openTaskCapsEditor: (task: Task) => void;
  closePresetModal: () => void;
  savePreset: (params: {
    editingId: string | null;
    name: string;
    mode: string;
    capabilities: string[];
  }) => Promise<void>;
  saveTaskCaps: (taskId: number, mode: string, capabilities: string[]) => Promise<void>;
  requestDeletePreset: (preset: Preset) => void;

  runAnalysis: () => Promise<void>;
  cancelRun: () => Promise<void>;
  runTaskNow: (task: Task) => Promise<void>;
  runTaskById: (taskId: number) => Promise<void>;
  requestDeleteRun: (run: Run) => void;
  setActiveTab: (tab: string) => void;

  openConfirm: (title: string, message: string, action: () => void, okText?: string) => void;
  closeConfirm: () => void;
  confirmOk: () => void;

  showError: (message: string) => void;
  showNotice: (message: string) => void;
  showSuccess: (message: string) => void;

  clearPrefs: () => void;
  setStyleName: (style: string) => void;
}

const ConsoleContext = createContext<ConsoleStore | null>(null);

const PREFS_KEY = "soinsight.console.prefs.v1";
const PAGE_SIZE_KEY = "soinsight.console.pageSize";
const HEALTH_POLL_MS = 15000;

function loadPrefs(): Record<string, unknown> | null {
  try {
    const raw = window.localStorage.getItem(PREFS_KEY);
    if (!raw) return null;
    const data = JSON.parse(raw);
    return data && typeof data === "object" ? data : null;
  } catch {
    return null;
  }
}

function targetNameFromPath(value: string): string {
  return value.split(/[\\/]/).pop() || value;
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthChecked, setHealthChecked] = useState(false);
  const [healthChecking, setHealthChecking] = useState(false);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [presets, setPresets] = useState<Preset[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectsLoaded, setProjectsLoaded] = useState(false);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [tasksLoaded, setTasksLoaded] = useState(false);
  const [presetsLoaded, setPresetsLoaded] = useState(false);
  const [pageSize, setPageSizeState] = useState(() => {
    try {
      const saved = Number(window.localStorage.getItem(PAGE_SIZE_KEY));
      if (saved === 10 || saved === 20 || saved === 50) return saved;
    } catch {
      /* 忽略 localStorage 不可用 */
    }
    return 10;
  });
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
  const [subRun, setSubRun] = useState<Run | null>(null);

  const [target, setTarget] = useState<Target | null>(null);
  const [mode, setMode] = useState("multi");
  const [capabilities, setCapabilities] = useState<string[]>([]);
  const [include, setInclude] = useState("");
  const [exclude, setExclude] = useState("");
  const [pathValue, setPathValue] = useState("");
  const [targetName, setTargetName] = useState("");
  const [taskName, setTaskName] = useState("");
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
  const [activeTab, setActiveTabState] = useState("summary");
  const [summaryProjectName, setSummaryProjectName] = useState("");
  const [summaryTaskName, setSummaryTaskName] = useState("");
  const [emptyState, setEmptyState] = useState<EmptyState | null>({ kind: "idle" });
  const [selectedPresetId, setSelectedPresetIdState] = useState("");
  const [taskRunBusy, setTaskRunBusy] = useState(false);

  const [styleName, setStyleNameState] = useState(() => {
    const saved = document.documentElement.dataset.style;
    return saved && ["a", "b", "c", "d", "e", "f", "g", "h"].indexOf(saved) >= 0 ? saved : "b";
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
    mode,
    capabilities,
    include,
    exclude,
    pathValue,
    targetName,
    taskName,
    taskDescription,
    running,
    cancelling,
    timeout: Number(health?.analysis_timeout_seconds) || 180,
    response,
    selectedPresetId,
    taskRunBusy,
    currentRun,
  };

  const healthRef = useRef<Health | null>(null);
  healthRef.current = health;
  const timeoutRef = useRef(180);
  timeoutRef.current = latest.current.timeout;
  const analyzerSigRef = useRef("");
  const overviewLoadingRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const elapsedTimerRef = useRef<number | null>(null);
  const taskPollRef = useRef<number | null>(null);
  const prefsClearedRef = useRef(false);
  const [restored, setRestored] = useState(false);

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
        setSubRun(null);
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

  /* ---------- prefs & style ---------- */

  useEffect(() => {
    const prefs = loadPrefs();
    if (prefs) {
      if (prefs.mode === "scan") setMode("scan");
      if (Array.isArray(prefs.capabilities)) {
        setCapabilities(
          (prefs.capabilities as unknown[]).filter(
            (id): id is string => typeof id === "string" && !!id
          )
        );
      }
      if (prefs.currentProjectId) setCurrentProjectId(Number(prefs.currentProjectId));
      if (typeof prefs.path === "string" && prefs.path) {
        const savedPath = prefs.path;
        setPathValue(savedPath);
        setTarget({
          kind: "path",
          name: targetNameFromPath(savedPath),
          size: null,
          path: savedPath,
        });
        setTargetName((prev) => (prev.trim() ? prev : targetNameFromPath(savedPath)));
      }
    }
    setRestored(true);
  }, []);

  useEffect(() => {
    if (!restored || prefsClearedRef.current) return;
    try {
      window.localStorage.setItem(
        PREFS_KEY,
        JSON.stringify({
          mode,
          capabilities,
          currentProjectId,
          path: pathValue,
        })
      );
    } catch {
      /* quota / private mode */
    }
  }, [restored, mode, capabilities, currentProjectId, pathValue]);

  useEffect(() => {
    const known = new Set(capPresets.map((p) => p.id));
    setCapabilities((prev) => {
      const next = prev.filter((id) => known.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [capPresets]);

  const setStyleName = useCallback((style: string) => {
    const next = ["a", "b", "c", "d", "e", "f", "g", "h"].indexOf(style) >= 0 ? style : "b";
    document.documentElement.dataset.style = next;
    try {
      window.localStorage.setItem("soinsight-console-style", next);
    } catch {
      /* ignore */
    }
    setStyleNameState(next);
  }, []);

  const setPageSize = useCallback((size: number) => {
    const next = size === 10 || size === 20 || size === 50 ? size : 10;
    try {
      window.localStorage.setItem(PAGE_SIZE_KEY, String(next));
    } catch {
      /* ignore */
    }
    setPageSizeState(next);
    setProjectPage(1);
    setTaskPage(1);
    setHistoryPage(1);
    setTaskRunPage(1);
    setOvProjectsPage(1);
    setOvRecentPage(1);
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
      if (taskPollRef.current !== null) window.clearInterval(taskPollRef.current);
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

  const setView = useCallback(
    (name: ViewName) => {
      if (name === "results" && !latest.current.response) return;
      closeTransientUi();
      setViewState(name);
      syncUrl(viewPath(name));
      window.scrollTo({ top: 0, behavior: "auto" });
    },
    [closeTransientUi, syncUrl]
  );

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
      setSubRun(null);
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
      setSubRun(null);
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

  const openRunPage = useCallback(
    (run: Run) => {
      setSubRun(run);
      syncUrl("/run/" + run.id);
      window.scrollTo({ top: 0, behavior: "auto" });
    },
    [syncUrl]
  );

  const openRunById = useCallback(
    async (runId: number) => {
      closeTransientUi();
      setViewState("project");
      setSubRun(null);
      setTaskRunPage(1);
      setSubPage({ taskId: 0, runs: [], loading: true });
      syncUrl("/run/" + runId);
      try {
        const data = await apiFetch("/api/task-runs/" + runId, { cache: "no-store" }).then(
          readJson<{ run?: Run; error?: string }>
        );
        const run = data && data.run;
        if (!run) throw new Error((data && data.error) || "实例不存在");
        const taskData = await apiFetch("/api/tasks/" + run.task_id, { cache: "no-store" }).then(
          readJson<{ task?: Task; error?: string }>
        );
        const task = taskData && taskData.task;
        if (!task) throw new Error((taskData && taskData.error) || "任务不存在");
        const runsData = await apiFetch("/api/tasks/" + run.task_id + "/runs", {
          cache: "no-store",
        }).then(readJson<{ runs?: Run[] }>);
        setCurrentProjectId(task.project_id);
        setSubPage({
          taskId: run.task_id,
          task,
          runs: (runsData && runsData.runs) || [],
          loading: false,
        });
        setSubRun(run);
        window.scrollTo({ top: 0, behavior: "auto" });
      } catch (err) {
        setSubPage(null);
        setSubRun(null);
        showError(err && (err as Error).message ? (err as Error).message : String(err));
        fallbackToProject();
      }
    },
    [closeTransientUi, fallbackToProject, showError, syncUrl]
  );

  const backToProjects = useCallback(() => {
    setViewState("config");
    setSubPage(null);
    setSubRun(null);
    syncUrl(viewPath("config"));
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [syncUrl]);

  const backToProject = useCallback(() => {
    setSubPage(null);
    setSubRun(null);
    const projectId = latest.current.currentProjectId;
    syncUrl(projectId ? "/project/" + projectId : viewPath("config"));
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [syncUrl]);

  const backToTask = useCallback(() => {
    setSubRun(null);
    const taskId = subPage ? subPage.taskId : 0;
    if (taskId) {
      syncUrl("/task/" + taskId);
    } else {
      const projectId = latest.current.currentProjectId;
      syncUrl(projectId ? "/project/" + projectId : viewPath("config"));
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [subPage, syncUrl]);

  const viewTaskRun = useCallback(
    async (runId: number) => {
      try {
        const data = await apiFetch("/api/task-runs/" + runId, { cache: "no-store" }).then(
          readJson<{ run?: Run; error?: string }>
        );
        const run = data && data.run;
        if (!run) throw new Error((data && data.error) || "实例不存在");
        if (!run.result || run.status === "running") {
          throw new Error("实例 " + run.seq + " 还在运行中，结束后才能查看结果");
        }
        setResponse(run.result);
        setSummaryProjectName(run.project_name || "");
        setSummaryTaskName((run.task_name || "") + " · 实例 " + run.seq);
        setCurrentRun(run);
        setEmptyState(null);
        setActiveTabState("summary");
        setViewState("results");
        syncUrl("/run/" + run.id + "/result");
        window.scrollTo({ top: 0, behavior: "auto" });
      } catch (err) {
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [showError, syncUrl]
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
    if (route.kind === "run") {
      await openRunById(route.id);
      return;
    }
    await viewTaskRun(route.id);
  }, [closeTransientUi, openProjectDetail, openRunById, openTaskDetail, setView, viewTaskRun]);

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
                setSubRun(null);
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
    setTarget({ kind: "sample", name: sample.name, size: sample.size, path: sample.path });
    setTargetName((prev) => (prev.trim() ? prev : sample.name));
  }, [samples]);

  const useTypedPath = useCallback(() => {
    const value = latest.current.pathValue.trim();
    if (!value) return;
    setTarget({
      kind: "path",
      name: targetNameFromPath(value),
      size: null,
      path: value,
    });
    setTargetName((prev) => (prev.trim() ? prev : targetNameFromPath(value)));
  }, []);

  const setUploadTarget = useCallback((file: File) => {
    setTarget({ kind: "upload", name: file.name, size: file.size, file });
    setTargetName((prev) => (prev.trim() ? prev : file.name));
  }, []);

  const clearTarget = useCallback(() => {
    setTarget(null);
    setTargetName("");
  }, []);

  /* ---------- capabilities ---------- */

  const toggleCapability = useCallback((id: string) => {
    prefsClearedRef.current = false;
    setCapabilities((prev) =>
      prev.indexOf(id) >= 0 ? prev.filter((x) => x !== id) : [...prev, id]
    );
  }, []);

  const toggleScan = useCallback(() => {
    prefsClearedRef.current = false;
    setMode((prev) => (prev === "scan" ? "multi" : "scan"));
  }, []);

  const toggleGroup = useCallback((key: string) => {
    prefsClearedRef.current = false;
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
    prefsClearedRef.current = false;
    setCapabilities(latest.current.capPresets.map((p) => p.id));
    setMode("multi");
  }, []);

  const clearCapabilities = useCallback(() => {
    prefsClearedRef.current = false;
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
    prefsClearedRef.current = false;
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
    if (cur.running || !cur.target) return;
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
    const project = cur.projects.filter((p) => p.id === cur.currentProjectId)[0];
    setProgress({
      targetName: cur.target.name,
      targetSize: cur.target.size,
      stage:
        (project ? project.name + "：" : "") +
        (cur.mode === "scan" ? "全量分析（basic + advanced + security）" : "自定义分析项：" + cur.capabilities.length + " 项"),
    });
    setViewState("results");
    syncUrl(viewPath("results"));
    window.scrollTo({ top: 0, behavior: "auto" });

    closeElapsedTimer();
    const startedAt = performance.now();
    elapsedTimerRef.current = window.setInterval(() => {
      setElapsed((performance.now() - startedAt) / 1000);
    }, 100);

    const params = new URLSearchParams();
    params.set("mode", cur.mode);
    params.set("project_id", String(cur.currentProjectId));
    params.set("task_name", cur.taskName.trim() || cur.targetName.trim() || "");
    params.set("task_description", cur.taskDescription.trim());
    if (cur.mode === "scan") params.set("modules", "basic,advanced,security");
    else params.set("capabilities", cur.capabilities.join(","));

    const headers: Record<string, string> = {};
    let body: BodyInit | undefined;
    if (cur.target.kind === "upload" && cur.target.file) {
      body = cur.target.file;
      headers["X-Filename"] = cur.target.name;
    } else {
      params.set("path", cur.target.path || "");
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
      setResponse(data);
      const projectName = project ? project.name : "";
      setSummaryProjectName(projectName);
      setSummaryTaskName(cur.taskName.trim() || cur.targetName.trim() || "");
      setCurrentRun(null);
      setEmptyState(null);
      setActiveTabState("summary");
      void loadProjects();
    } catch (err) {
      const message = err && (err as Error).message ? (err as Error).message : String(err);
      if (message.indexOf("已取消") >= 0) {
        showNotice("已停止本次分析，服务端子进程已终止。");
        setEmptyState({ kind: "notice" });
      } else {
        showError(message);
        setEmptyState({ kind: "error", message });
      }
    } finally {
      closeElapsedTimer();
      abortRef.current = null;
      setProgress(null);
      setRunning(false);
      setCancelling(false);
      setElapsed(0);
      setTaskDescription("");
    }
  }, [closeElapsedTimer, loadProjects, showError, showNotice, syncUrl]);

  const cancelRun = useCallback(async () => {
    if (!latest.current.running || latest.current.cancelling) return;
    setCancelling(true);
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
        showError("已有分析在进行中，请稍候");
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
        showNotice("实例 " + run.seq + " 已启动，正在运行…");
        await loadProjects();
        await openTaskDetail(task.id);
        if (taskPollRef.current !== null) window.clearInterval(taskPollRef.current);
        taskPollRef.current = window.setInterval(async () => {
          try {
            const r = await apiFetch("/api/task-runs/" + run.id, {
              cache: "no-store",
              timeout: 10000,
            }).then(readJson<{ run?: Run }>);
            const cur = r && r.run;
            if (!cur || cur.status === "running") return;
            if (taskPollRef.current !== null) {
              window.clearInterval(taskPollRef.current);
              taskPollRef.current = null;
            }
            showSuccess("实例 " + cur.seq + " 已完成：" + (cur.status === "success" ? "成功" : "失败"));
            setTaskRunBusy(false);
            await loadProjects();
            await openTaskDetail(task.id);
          } catch {
            /* single poll failure is fine */
          }
        }, 1500);
      } catch (err) {
        setTaskRunBusy(false);
        showError(err && (err as Error).message ? (err as Error).message : String(err));
      }
    },
    [loadProjects, openTaskDetail, showError, showNotice, showSuccess]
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
            const sub = subPage;
            setSubRun(null);
            if (sub) await openTaskDetail(sub.taskId);
          } catch (err) {
            showError(err && (err as Error).message ? (err as Error).message : String(err));
          }
        })();
      });
    },
    [openConfirm, openTaskDetail, showError, showSuccess, subPage]
  );

  /* ---------- prefs ---------- */

  const clearPrefs = useCallback(() => {
    openConfirm(
      "清除本地偏好",
      "分析模式、已选能力、服务器路径与当前项目选择都会回到初始状态；已保存的项目、任务与分析结果不受影响。",
      () => {
        prefsClearedRef.current = true;
        setMode("multi");
        setCapabilities([]);
        setCurrentProjectId(null);
        setInclude("");
        setExclude("");
        setPathValue("");
        setTarget(null);
        setTargetName("");
        if (latest.current.view === "project") {
          setViewState("config");
          syncUrl(viewPath("config"), true);
        }
        try {
          window.localStorage.removeItem(PREFS_KEY);
        } catch {
          /* private mode */
        }
        showSuccess("本地偏好已清除");
      },
      "清除"
    );
  }, [openConfirm, showSuccess, syncUrl]);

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
    pageSize,
    setPageSize,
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
    subRun,
    target,
    mode,
    capabilities,
    include,
    exclude,
    pathValue,
    targetName,
    taskName,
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
    activeTab,
    summaryProjectName,
    summaryTaskName,
    emptyState,
    selectedPresetId,
    taskRunBusy,
    styleName,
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
    openRunPage,
    backToProjects,
    backToProject,
    backToTask,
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
    setTaskName,
    setTaskDescription,
    setTargetName,
    setPathValue,
    setInclude,
    setExclude,
    setUploadTarget,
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
    setActiveTab,
    openConfirm,
    closeConfirm,
    confirmOk,
    showError,
    showNotice,
    showSuccess,
    clearPrefs,
    setStyleName,
  };

  return <ConsoleContext.Provider value={store}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleStore {
  const store = useContext(ConsoleContext);
  if (!store) throw new Error("useConsole must be used inside ConsoleProvider");
  return store;
}
