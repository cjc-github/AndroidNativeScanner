import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const { store } = vi.hoisted(() => ({ store: {} as Record<string, unknown> }));

vi.mock("../state", () => ({ useConsole: () => store }));

import { SettingsView } from "./SettingsView";

const saveSettings = vi.fn();
const loadStorageStats = vi.fn();
const showError = vi.fn();

describe("SettingsView runtime settings", () => {
  beforeEach(() => {
    saveSettings.mockReset();
    loadStorageStats.mockReset();
    showError.mockReset();
    Object.assign(store, {
      styleName: "b",
      setStyleName: vi.fn(),
      health: {
        ok: true,
        version: "2.0.0",
        python: "3.10.4",
        platform: "Windows",
        repo_root: "E:/repo",
        registered_analyzers: ["basic.file"],
        analysis_timeout_seconds: 180,
      },
      catalogModules: [],
      settings: {
        analysis_timeout_seconds: 180,
        max_upload_mb: 128,
        max_reports_kept: 20,
        max_concurrent_analyses: 2,
        max_results_kept: 200,
        result_retention_days: 0,
        max_tasks_kept: 0,
      },
      storageStats: {
        results_files: 3,
        results_bytes: 2048,
        uploads_files: 1,
        uploads_bytes: 1024,
        reports_files: 2,
        reports_bytes: 512,
      },
      saveSettings,
      loadStorageStats,
      showError,
    });
  });

  it("saves edited numeric settings", async () => {
    render(<SettingsView />);
    fireEvent.click(screen.getByRole("tab", { name: "运行环境" }));

    const timeout = screen.getByLabelText("单次分析超时上限（秒）");
    const upload = screen.getByLabelText("上传文件大小上限（MiB）");
    const reports = screen.getByLabelText("报告保留数量（份）");
    const concurrency = screen.getByLabelText("最大并发分析数");
    const results = screen.getByLabelText("运行结果保留数量（条）");
    const resultDays = screen.getByLabelText("结果按天保留（天）");
    const tasksKept = screen.getByLabelText("任务保留数量（个）");

    fireEvent.change(timeout, { target: { value: "300" } });
    fireEvent.change(upload, { target: { value: "256" } });
    fireEvent.change(reports, { target: { value: "50" } });
    fireEvent.change(concurrency, { target: { value: "3" } });
    fireEvent.change(results, { target: { value: "500" } });
    fireEvent.change(resultDays, { target: { value: "30" } });
    fireEvent.change(tasksKept, { target: { value: "10" } });
    fireEvent.click(screen.getByRole("button", { name: "保存设置" }));

    expect(saveSettings).toHaveBeenCalledWith({
      analysis_timeout_seconds: 300,
      max_upload_mb: 256,
      max_reports_kept: 50,
      max_concurrent_analyses: 3,
      max_results_kept: 500,
      result_retention_days: 30,
      max_tasks_kept: 10,
    });
    expect(loadStorageStats).toHaveBeenCalled();
  });

  it("validates ranges and restores defaults in the draft", async () => {
    render(<SettingsView />);
    fireEvent.click(screen.getByRole("tab", { name: "运行环境" }));

    fireEvent.change(screen.getByLabelText("单次分析超时上限（秒）"), {
      target: { value: "1" },
    });
    fireEvent.click(screen.getByRole("button", { name: "保存设置" }));
    expect(showError).toHaveBeenCalledWith("单次分析超时上限必须在 10-3600 之间");
    expect(saveSettings).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "恢复默认值" }));
    expect(screen.getByLabelText("单次分析超时上限（秒）")).toHaveValue(180);
    expect(screen.getByLabelText("最大并发分析数")).toHaveValue(2);
  });
});
