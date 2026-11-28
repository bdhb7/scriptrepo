import { describe, expect, it } from "vitest";

import { formatBytes, parseUnifiedDiff } from "./scripts";

describe("parseUnifiedDiff", () => {
  it("classifies lines", () => {
    const lines = parseUnifiedDiff("--- v1\n+++ v2\n@@ -1,2 +1,2 @@\n a\n-b\n+B");
    expect(lines.map((l) => l.kind)).toEqual(["meta", "meta", "hunk", "ctx", "del", "add"]);
  });

  it("handles an empty diff", () => {
    expect(parseUnifiedDiff("")).toEqual([]);
  });
});

describe("formatBytes", () => {
  it("formats sizes", () => {
    expect(formatBytes(12)).toBe("12 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(1024 * 1024)).toBe("1.00 MB");
  });
});
