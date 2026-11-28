import { afterEach, describe, expect, it, vi } from "vitest";

import { getThemePref, setThemePref } from "./theme";

const matchMedia = (dark: boolean) =>
  vi.fn().mockReturnValue({ matches: dark, addEventListener: vi.fn() });

afterEach(() => {
  localStorage.clear();
  document.documentElement.classList.remove("dark");
});

describe("theme", () => {
  it("remembers the choice and toggles the dark class", () => {
    window.matchMedia = matchMedia(false);
    expect(getThemePref()).toBe("system");
    setThemePref("dark");
    expect(localStorage.getItem("sr-theme")).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    setThemePref("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });

  it("system follows the OS preference", () => {
    window.matchMedia = matchMedia(true);
    setThemePref("system");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });
});
