import { beforeEach, describe, expect, it } from "vitest";
import {
  readStoredBool,
  readStoredRecord,
  writeStoredBool,
  writeStoredRecord,
} from "./persist";

describe("persist helpers", () => {
  beforeEach(() => window.localStorage.clear());

  it("round-trips boolean records and ignores malformed values", () => {
    writeStoredRecord("k", { basic: true, security: false });
    expect(readStoredRecord("k")).toEqual({ basic: true, security: false });
    window.localStorage.setItem("k", "not-json");
    expect(readStoredRecord("k")).toEqual({});
    window.localStorage.setItem("k", JSON.stringify({ a: "yes", b: false, c: 1 }));
    expect(readStoredRecord("k")).toEqual({ b: false });
  });

  it("round-trips booleans with fallback", () => {
    expect(readStoredBool("flag", true)).toBe(true);
    writeStoredBool("flag", false);
    expect(readStoredBool("flag", true)).toBe(false);
    writeStoredBool("flag", true);
    expect(readStoredBool("flag", false)).toBe(true);
  });
});
