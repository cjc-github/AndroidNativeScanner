import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { SearchInput } from "./common";

describe("SearchInput", () => {
  it("shows the clear button only when there is a value", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <SearchInput value="" onValueChange={onChange} aria-label="搜索项目" />
    );
    expect(screen.queryByRole("button", { name: "清空搜索" })).toBeNull();

    rerender(
      <SearchInput value="demo" onValueChange={onChange} aria-label="搜索项目" />
    );
    expect(screen.getByRole("button", { name: "清空搜索" })).toBeInTheDocument();
  });

  it("clears on button click and on Escape", () => {
    const onChange = vi.fn();
    render(
      <SearchInput value="abc" onValueChange={onChange} aria-label="搜索项目" />
    );

    fireEvent.click(screen.getByRole("button", { name: "清空搜索" }));
    expect(onChange).toHaveBeenLastCalledWith("");

    fireEvent.keyDown(screen.getByLabelText("搜索项目"), { key: "Escape" });
    expect(onChange).toHaveBeenLastCalledWith("");
  });

  it("forwards typed values", () => {
    const onChange = vi.fn();
    render(
      <SearchInput value="" onValueChange={onChange} aria-label="搜索项目" />
    );
    fireEvent.change(screen.getByLabelText("搜索项目"), {
      target: { value: "foo" },
    });
    expect(onChange).toHaveBeenCalledWith("foo");
  });
});
