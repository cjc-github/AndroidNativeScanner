import type { BinaryKind } from "./fileType";

export type ViewName =
  | "overview"
  | "config"
  | "project"
  | "results"
  | "history"
  | "presets"
  | "settings";

export type ToastKind = "error" | "notice" | "success";

export interface Toast {
  id: number;
  message: string;
  kind: ToastKind;
}

export interface AppSettings {
  analysis_timeout_seconds: number;
  max_upload_mb: number;
  max_reports_kept: number;
  max_concurrent_analyses: number;
  max_results_kept: number;
  result_retention_days: number;
  max_tasks_kept: number;
}

export interface StorageStats {
  results_files: number;
  results_bytes: number;
  uploads_files: number;
  uploads_bytes: number;
  reports_files: number;
  reports_bytes: number;
}

export interface Health {
  ok: boolean;
  version: string;
  python: string;
  platform: string;
  repo_root: string;
  registered_analyzers: string[];
  analysis_timeout_seconds: number;
  settings?: AppSettings;
  catalog_error?: string;
  [key: string]: unknown;
}

export interface Sample {
  name: string;
  size: number;
  path: string;
}

export interface Project {
  id: number;
  name: string;
  description: string;
  version: string;
  created_at: number;
  task_count: number;
  [key: string]: unknown;
}

export interface Task {
  id: number;
  project_id: number;
  project_name?: string;
  name: string;
  description?: string;
  target_name?: string;
  status?: string;
  mode?: string;
  capabilities?: string[];
  modules?: string;
  created_at: number;
  updated_at?: number;
  finding_count?: number;
  run_count?: number;
  duration_ms?: number;
  [key: string]: unknown;
}

export interface Run {
  id: number;
  task_id: number;
  seq: number;
  project_id?: number;
  project_name?: string;
  task_name?: string;
  target_name?: string;
  target_path?: string;
  status: string;
  mode?: string;
  capabilities?: string[];
  modules?: string;
  created_at: number;
  duration_ms?: number;
  analyzer_count?: number;
  finding_count?: number;
  exit_code?: number;
  error_message?: string;
  result?: AnalyzeResponse | null;
  result_lazy?: boolean;
  queue_state?: string;
  [key: string]: unknown;
}

export interface Finding {
  rule_id?: string;
  title?: string;
  message?: string;
  severity?: string;
  confidence?: string;
  remediation?: string;
  [key: string]: unknown;
}

export interface Diagnostic {
  code?: string;
  level?: string;
  analyzer_id?: string;
  message?: string;
  [key: string]: unknown;
}

export interface AnalyzerResult {
  status?: string;
  duration_ms?: number;
  cache_hit?: boolean;
  text?: string;
  diagnostics?: Diagnostic[];
  data?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ScanTarget {
  path?: string;
  sha256?: string;
  name?: string;
  size?: number;
  [key: string]: unknown;
}

export interface ScanResult {
  target?: ScanTarget;
  started_at?: string;
  duration_ms?: number;
  results?: Record<string, AnalyzerResult>;
  resolved_analyzers?: string[];
  findings?: Finding[];
  diagnostics?: Diagnostic[];
  [key: string]: unknown;
}

export interface BatchPayload {
  summary?: {
    target_count?: number;
    completed_count?: number;
    failed_count?: number;
    failed?: string[];
    finding_count?: number;
    [key: string]: unknown;
  };
  results?: Record<string, ScanResult>;
  [key: string]: unknown;
}

export interface ReportInfo {
  path: string;
  name: string;
  size: number;
  url: string;
}

export interface AnalyzeResponse {
  ok?: boolean;
  error?: string;
  stderr_tail?: string;
  command?: string[];
  exit_code?: number;
  report?: ReportInfo;
  payload?: {
    result?: ScanResult;
    summary?: BatchPayload["summary"];
    results?: Record<string, ScanResult>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface Preset {
  id: string;
  name: string;
  mode: string;
  capabilities: string[];
  updated_at?: number;
  [key: string]: unknown;
}

export interface CatalogCapability {
  id: string;
  name?: string;
  description?: string;
  implemented?: boolean;
  [key: string]: unknown;
}

export interface CatalogModule {
  id: string;
  name: string;
  capabilities?: CatalogCapability[];
  [key: string]: unknown;
}

export interface CatalogMeta {
  name: string;
  desc: string;
}

export interface OverviewDay {
  date: string;
  label: string;
  tasks?: number;
  success?: number;
  errors?: number;
  findings?: number;
  [key: string]: unknown;
}

export interface OverviewProject {
  id: number;
  name: string;
  task_count?: number;
  success_count?: number;
  finding_count?: number;
  last_status?: string;
  last_scan_at?: number;
  [key: string]: unknown;
}

export interface OverviewFailure {
  id: number;
  name: string;
  project_name?: string;
  target_name?: string;
  error_message?: string;
  created_at: number;
  [key: string]: unknown;
}

export interface Overview {
  metrics?: {
    project_count?: number;
    task_count?: number;
    success_rate?: number;
    finding_total?: number;
    avg_duration_ms?: number;
    [key: string]: unknown;
  };
  jobs?: { running?: number; queued?: number; [key: string]: unknown };
  severity?: Record<string, number>;
  trend?: OverviewDay[];
  recent_failures?: OverviewFailure[];
  failure_reasons?: { message?: string; count?: number; [key: string]: unknown }[];
  projects?: OverviewProject[];
  [key: string]: unknown;
}

export interface SymbolFunction {
  name: string;
  signature?: string;
  namespace?: string;
  language?: string;
  bind?: string;
  visibility?: string;
  address?: string;
  size?: string | number;
  source?: string;
  [key: string]: unknown;
}

export interface Target {
  kind: "upload" | "sample" | "path";
  name: string;
  size: number | null;
  path?: string;
  file?: File;
  detectedType?: BinaryKind;
  typeChecking?: boolean;
}
