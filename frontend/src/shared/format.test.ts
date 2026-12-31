import { describe, expect, it } from "vitest";
import { fmtEpoch, fmtTime, fmtTimeFull } from "./format";

describe("time format", () => {
  it("formats timestamps with seconds", () => {
    const date = new Date(2026, 11, 30, 9, 5, 7);
    const text = fmtTime(date.toISOString());
    expect(text).toBe("2026-12-30 09:05:07");
    expect(fmtTimeFull(date.toISOString())).toBe(text);
  });

  it("formats epoch seconds with seconds", () => {
    const date = new Date(2026, 0, 2, 3, 4, 5);
    expect(fmtEpoch(Math.floor(date.getTime() / 1000))).toBe("2026-01-02 03:04:05");
  });
});
