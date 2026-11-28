import { act, fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp, stubFetch } from "../test/utils";
import { ScriptsPage } from "./ScriptsPage";

const script = {
  id: "1",
  name: "Sao lưu DB",
  slug: "sao-luu-db",
  language: "bash",
  tags: ["backup"],
  visibility: "private",
  current_version: 2,
  public_version: 1,
  owner: { id: "u", email: "a@example.com", display_name: "Alice" },
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-02T00:00:00Z",
};

describe("ScriptsPage", () => {
  it("lists scripts with language and visibility badges", async () => {
    stubFetch({
      "/api/scripts?": { items: [script], total: 1, page: 1, page_size: 25 },
      "/api/scripts/tags": [{ tag: "backup", count: 1 }],
    });
    renderApp(<ScriptsPage />);
    expect(await screen.findByText("Sao lưu DB")).toBeTruthy();
    const card = within(screen.getByRole("link", { name: /Sao lưu DB/ }));
    expect(card.getByText("Bash")).toBeTruthy();
    expect(card.getByText("Công khai")).toBeTruthy();
    expect(card.getByText("#backup")).toBeTruthy();
  });

  it("switches to the table view and remembers it", async () => {
    stubFetch({
      "/api/scripts?": { items: [script], total: 1, page: 1, page_size: 25 },
      "/api/scripts/tags": [],
    });
    renderApp(<ScriptsPage />);
    await screen.findByText("Sao lưu DB");
    await act(async () => fireEvent.click(screen.getByRole("button", { name: /Bảng/ })));
    expect(screen.getByRole("table")).toBeTruthy();
    expect(localStorage.getItem("sr-scripts-view")).toBe("table");
  });

  it("focuses the search box on '/'", async () => {
    stubFetch({ "/api/scripts?": { items: [], total: 0, page: 1, page_size: 25 }, "/api/scripts/tags": [] });
    renderApp(<ScriptsPage />);
    await act(async () => fireEvent.keyDown(document.body, { key: "/" }));
    expect(document.activeElement).toBe(screen.getByRole("searchbox", { name: /Tìm theo tên/ }));
  });

  it("sends the search to the API after typing", async () => {
    const calls = stubFetch({ "/api/scripts?": { items: [], total: 0, page: 1, page_size: 25 }, "/api/scripts/tags": [] });
    renderApp(<ScriptsPage />);
    fireEvent.change(screen.getByRole("searchbox", { name: /Tìm theo tên/ }), { target: { value: "sao luu" } });
    await new Promise((r) => setTimeout(r, 400));
    expect(calls.some((c) => c.includes("q=sao+luu"))).toBe(true);
  });
});
