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
  targetIndex?: number;
  targetTotal?: number;
  current?: string;
  completed?: number;
  total?: number;
  finished?: { analyzer_id: string; status: string; line?: string }[];
}

export interface EmptyState {
  kind: "idle" | "running" | "error" | "notice";
  message?: string;
}

export interface LatestState {
  health: Health | null;
  view: ViewName;
  currentProjectId: number | null;
  projects: Project[];
  tasks: Task[];
  presets: Preset[];
  capPresets: CapPreset[];
  target: Target | null;
  uploadTargets: Target[];
  mode: string;
  capabilities: string[];
  include: string;
  exclude: string;
  pathValue: string;
  targetName: string;
  taskDescription: string;
  running: boolean;
  cancelling: boolean;
  timeout: number;
  response: AnalyzeResponse | null;
  selectedPresetId: string;
  taskRunBusy: boolean;
  currentRun: Run | null;
  subPage: SubPage | null;
}

export interface ConsoleStore {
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
  target: Target | null;
  uploadTargets: Target[];
  mode: string;
  capabilities: string[];
  include: string;
  exclude: string;
  pathValue: string;
  targetName: string;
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
  resultsMode: "list" | "detail";
  resultRuns: Run[];
  resultRunsTotal: number;
  resultRunsLoading: boolean;
  resultRunsLoaded: boolean;
  activeTab: string;
  summaryProjectName: string;
  summaryTaskName: string;
  emptyState: EmptyState | null;
  selectedPresetId: string;
  taskRunBusy: boolean;
  styleName: string;
  settings: AppSettings;
  storageStats: StorageStats | null;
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
  loadResultRuns: (params?: {
    project_id?: string;
    status?: string;
    q?: string;
    page?: number;
    page_size?: number;
  }) => Promise<void>;
  saveSettings: (next: AppSettings) => Promise<void>;
  loadStorageStats: () => Promise<void>;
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
  backToProjects: () => void;
  backToProject: () => void;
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
  setTaskDescription: (v: string) => void;
  setTargetName: (v: string) => void;
  setPathValue: (v: string) => void;
  setInclude: (v: string) => void;
  setExclude: (v: string) => void;
  setUploadTarget: (file: File) => void;
  setUploadTargets: (files: File[]) => void;
  removeUploadTarget: (index: number) => void;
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
  cancelTaskRun: (runId: number) => Promise<void>;
  setActiveTab: (tab: string) => void;

  openConfirm: (title: string, message: string, action: () => void, okText?: string) => void;
  closeConfirm: () => void;
  confirmOk: () => void;

  showError: (message: string) => void;
  showNotice: (message: string) => void;
  showSuccess: (message: string) => void;

  setStyleName: (style: string) => void;
}
