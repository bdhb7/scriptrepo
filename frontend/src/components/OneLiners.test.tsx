import { act, fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp, stubClipboard } from "../test/utils";
import { OneLiners } from "./OneLiners";

const props = {
  language: "bash" as const,
  slug: "fix-dns",
  version: 3,
  sha256: "a".repeat(64),
  rawBase: "https://raw.example",
};

describe("OneLiners", () => {
  it("pins the version by default and copies with a toast", async () => {
    const writes = stubClipboard();
    renderApp(<OneLiners {...props} modes={["none"]} />);
    const codes = screen.getAllByText(/https:\/\/raw\.example\/r\/fix-dns@3/);
    expect(codes.length).toBeGreaterThan(2);
    expect(screen.getByText(/sha256sum -c/)).toBeTruthy();
    await act(async () => fireEvent.click(screen.getAllByRole("button", { name: /^Sao chép:/ })[0]));
    expect(writes[0]).toBe("curl -fsSL 'https://raw.example/r/fix-dns@3' | bash");
    expect(screen.getByRole("status").textContent).toContain("Đã copy");
  });

  it("latest shows a warning and drops hash-verified commands", async () => {
    renderApp(<OneLiners {...props} modes={["none"]} />);
    await act(async () => fireEvent.click(screen.getByLabelText(/bản mới nhất/)));
    expect(screen.getByRole("alert").textContent).toMatch(/latest/);
    expect(screen.queryByText(/sha256sum/)).toBeNull();
    expect(screen.getAllByText(/raw\.example\/r\/fix-dns'/).length).toBeGreaterThan(0);
  });

  it("token mode uses $SR_TOKEN, never a literal token", async () => {
    renderApp(<OneLiners {...props} modes={["token"]} />);
    expect(screen.getAllByText(/Authorization: Bearer \$SR_TOKEN/).length).toBeGreaterThan(0);
  });

  it("token mode puts the copyable 'set SR_TOKEN' line first", async () => {
    const writes = stubClipboard();
    renderApp(<OneLiners {...props} modes={["token"]} />);
    const buttons = screen.getAllByRole("button", { name: /^Sao chép:/ });
    expect(buttons[0].getAttribute("aria-label")).toMatch(/Đặt token/);
    await act(async () => fireEvent.click(buttons[0]));
    expect(writes[0]).toMatch(/^printf 'SR_TOKEN: '; stty -echo/);
  });
});
