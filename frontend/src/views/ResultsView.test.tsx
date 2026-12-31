import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const { store } = vi.hoisted(() => {
  const store: Record<string, unknown> = {};
  return { store };
});

vi.mock("../state", () => ({ useConsole: () => store }));

import { ResultsView } from "./ResultsView";

const loadResultRuns = vi.fn();

function resetStore() {
  loadResultRuns.mockReset();
  Object.assign(store, {
    resultsMode: "list",
    resultRuns: [],
    resultRunsTotal: 0,
    projects: [],
    resultRunsLoading: false,
    resultRunsLoaded: true,
    loadResultRuns,
    running: false,
    progress: null,
    elapsed: 0,
    cancelling: false,
    health: null,
    cancelRun: vi.fn(),
    viewTaskRun: vi.fn(),
    requestDeleteRun: vi.fn(),
    setView: vi.fn(),
    setActiveTab: vi.fn(),
  });
}

describe("ResultsView result list", () => {
  beforeEach(resetStore);

  it("lists finished runs and opens the selected result", async () => {
    store.resultRuns = [
      {
        id: 11,
        task_id: 2,
        seq: 3,
        project_id: 1,
        project_name: "项目甲",
        task_name: "任务一",
        target_name: "libfoo.so",
        target_path: "/tmp/libfoo.so",
        status: "success",
        mode: "scan",
        finding_count: 4,
        duration_ms: 1500,
        created_at: 1700000000,
      },
      {
        id: 12,
        task_id: 3,
        seq: 1,
        project_id: 2,
        project_name: "项目乙",
        task_name: "任务二",
        target_name: "bar.exe",
        status: "error",
        mode: "multi",
        capabilities: ["basic.pe", "security.risk"],
        finding_count: 0,
        duration_ms: 800,
        created_at: 1700000100,
      },
    ];
    store.resultRunsTotal = 2;

    render(<ResultsView />);

    await waitFor(() => expect(loadResultRuns).toHaveBeenCalled());
    expect(screen.getByText("任务一")).toBeInTheDocument();
    expect(screen.getByText("任务二")).toBeInTheDocument();
    expect(
      screen.getByText(
        "共 2 条已完成的分析结果，按运行时间倒序排列；点击实例名称或操作按钮进入详情。"
      )
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "实例 3" }));
    expect(store.viewTaskRun).toHaveBeenCalledWith(11);

    fireEvent.click(screen.getAllByLabelText("删除实例")[0]);
    expect(store.requestDeleteRun).toHaveBeenCalledWith(
      expect.objectContaining({ id: 11 })
    );
  });

  it("queries the server with project and status filters", async () => {
    store.resultRunsTotal = 2;
    store.projects = [
      { id: 1, name: "项目甲" },
      { id: 2, name: "项目乙" },
    ];
    store.resultRuns = [
      {
        id: 21,
        task_id: 1,
        seq: 1,
        project_id: 1,
        project_name: "项目甲",
        task_name: "甲任务",
        target_name: "a.so",
        status: "success",
        created_at: 1700000000,
      },
    ];

    render(<ResultsView />);
    await waitFor(() => expect(loadResultRuns).toHaveBeenCalled());

    fireEvent.change(screen.getByLabelText("按运行状态筛选"), {
      target: { value: "failed" },
    });
    await waitFor(() =>
      expect(loadResultRuns).toHaveBeenLastCalledWith(
        expect.objectContaining({ status: "failed", page: 1 })
      )
    );

    fireEvent.change(screen.getByLabelText("按项目筛选"), {
      target: { value: "1" },
    });
    await waitFor(() =>
      expect(loadResultRuns).toHaveBeenLastCalledWith(
        expect.objectContaining({ project_id: "1", status: "failed" })
      )
    );
  });
});
