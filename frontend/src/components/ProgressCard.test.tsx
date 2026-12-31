import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { ProgressCard } from "./ProgressCard";

describe("ProgressCard", () => {
  it("shows analyzer progress, current step and recent finished steps", () => {
    render(
      <ProgressCard
        progress={{
          targetName: "demo.dll",
          targetSize: 2048,
          stage: "正在运行 basic.pe",
          current: "basic.pe",
          completed: 1,
          total: 4,
          finished: [
            { analyzer_id: "basic.file", status: "success" },
            { analyzer_id: "basic.elf", status: "failed" },
          ],
        }}
        elapsed={1.25}
        timeoutSeconds={180}
        cancelling={false}
        onCancel={() => undefined}
      />
    );

    expect(screen.getByText("正在分析…")).toBeInTheDocument();
    expect(screen.getByText("demo.dll（2.0 KiB）")).toBeInTheDocument();
    expect(screen.getByText("已完成 1 / 4 个分析器")).toBeInTheDocument();
    expect(screen.getByText("当前 basic.pe")).toBeInTheDocument();
    expect(screen.getByText("basic.file · success")).toBeInTheDocument();
    expect(screen.getByText("basic.elf · failed")).toBeInTheDocument();
    const bar = screen.getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "25");
  });

  it("shows batch position and indeterminate bar when total is unknown", () => {
    const onCancel = vi.fn();
    render(
      <ProgressCard
        progress={{
          targetName: "b.dll",
          targetSize: null,
          stage: "批量分析",
          targetIndex: 2,
          targetTotal: 3,
        }}
        elapsed={0}
        timeoutSeconds={60}
        cancelling={false}
        onCancel={onCancel}
      />
    );

    expect(screen.getByText("正在批量分析（2/3）")).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).not.toHaveAttribute("aria-valuenow");
    fireEvent.click(screen.getByRole("button", { name: "■ 停止" }));
    expect(onCancel).toHaveBeenCalledTimes(1);
  });
});
