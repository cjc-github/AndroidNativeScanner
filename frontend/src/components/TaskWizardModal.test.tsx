import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const { store } = vi.hoisted(() => {
  const store: Record<string, unknown> & { calls: unknown[][] } = { calls: [] };
  const record = (name: string) => (...args: unknown[]) => {
    store.calls.push([name, ...args]);
  };
  Object.assign(store, {
    currentProjectId: 1,
    target: null,
    uploadTargets: [],
    capabilities: [],
    mode: "multi",
    running: false,
    cancelling: false,
    elapsed: 0,
    health: { analysis_timeout_seconds: 180 },
    capPresets: [{ id: "basic.file", name: "文件分析", brief: "", desc: "", unknown: false }],
    samples: [],
    presets: [],
    selectedPresetId: "",
    wizardOpen: true,
    wizardStep: 1,
    targetName: "",
    taskDescription: "",
    pathValue: "",
    include: "",
    exclude: "",
    setWizardStep: record("setWizardStep"),
    closeTaskModal: record("closeTaskModal"),
    setTargetName: record("setTargetName"),
    setTaskDescription: record("setTaskDescription"),
    setPathValue: record("setPathValue"),
    setInclude: record("setInclude"),
    setExclude: record("setExclude"),
    setUploadTarget: record("setUploadTarget"),
    setUploadTargets: record("setUploadTargets"),
    removeUploadTarget: record("removeUploadTarget"),
    useSelectedSample: record("useSelectedSample"),
    useTypedPath: record("useTypedPath"),
    clearTarget: record("clearTarget"),
    toggleCapability: record("toggleCapability"),
    toggleScan: record("toggleScan"),
    toggleGroup: record("toggleGroup"),
    selectAllCapabilities: record("selectAllCapabilities"),
    clearCapabilities: record("clearCapabilities"),
    setSelectedPresetId: record("setSelectedPresetId"),
    applySelectedPreset: record("applySelectedPreset"),
    deleteSelectedPreset: record("deleteSelectedPreset"),
    saveCurrentPreset: () => Promise.resolve(),
    runAnalysis: () => Promise.resolve(),
    cancelRun: () => Promise.resolve(),
    showError: record("showError"),
  });
  return { store };
});

vi.mock("../state", () => ({ useConsole: () => store }));

import { TaskWizardModal } from "./TaskWizardModal";

function resetStore() {
  store.calls = [];
  store.target = null;
  store.uploadTargets = [];
  store.targetName = "";
  store.running = false;
  store.wizardStep = 1;
  store.taskDescription = "";
}

describe("TaskWizardModal batch upload", () => {
  beforeEach(resetStore);

  it("lists multiple uploads with detected binary types and supports removal", () => {
    store.uploadTargets = [
      {
        kind: "upload",
        name: "liba.so",
        size: 1024,
        file: new File(["a"], "liba.so"),
        detectedType: "elf",
        typeChecking: false,
      },
      {
        kind: "upload",
        name: "demo.dll",
        size: 2048,
        file: new File(["b"], "demo.dll"),
        detectedType: "pe",
        typeChecking: false,
      },
    ];

    render(<TaskWizardModal />);

    expect(screen.getByText("已选择 2 个文件")).toBeInTheDocument();
    expect(screen.getByText("liba.so")).toBeInTheDocument();
    expect(screen.getByText("demo.dll")).toBeInTheDocument();
    expect(screen.getAllByText("ELF").length).toBeGreaterThan(0);
    expect(screen.getAllByText("PE / DLL").length).toBeGreaterThan(0);
    const nameInput = document.getElementById("target-name") as HTMLInputElement;
    expect(nameInput).toBeDisabled();
    expect(nameInput.placeholder).toContain("2 个任务");

    fireEvent.click(screen.getByRole("button", { name: "移除 liba.so" }));
    expect(store.calls).toContainEqual(["removeUploadTarget", 0]);

    fireEvent.click(screen.getByRole("button", { name: "下一步" }));
    expect(store.calls).toContainEqual(["setWizardStep", 2]);
  });

  it("shows the detected type hint for a single uploaded file", () => {
    const target = {
      kind: "upload" as const,
      name: "demo.dll",
      size: 2048,
      file: new File(["b"], "demo.dll"),
      detectedType: "pe" as const,
      typeChecking: false,
    };
    store.target = target;
    store.uploadTargets = [target];
    store.targetName = "demo.dll";

    render(<TaskWizardModal />);

    expect(screen.getByText(/PE \/ DLL · Windows PE \/ DLL 映像/)).toBeInTheDocument();
    const nameInput = document.getElementById("target-name") as HTMLInputElement;
    expect(nameInput).not.toBeDisabled();
    expect(nameInput.value).toBe("demo.dll");
  });

  it("shows a checking state while the type is still being detected", () => {
    const target = {
      kind: "upload" as const,
      name: "pending.so",
      size: 10,
      file: new File(["a"], "pending.so"),
      detectedType: "unknown" as const,
      typeChecking: true,
    };
    store.target = target;
    store.uploadTargets = [target];
    store.targetName = "pending.so";

    render(<TaskWizardModal />);

    expect(screen.getByText("检测中…")).toBeInTheDocument();
    expect(screen.getByText("正在检测目标类型…")).toBeInTheDocument();
  });
});
