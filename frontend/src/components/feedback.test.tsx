import { act, fireEvent, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it } from "vitest";

import { renderApp, stubClipboard } from "../test/utils";
import { useConfirm, useCopy } from "./feedback";

function CopyButton() {
  const copy = useCopy();
  return <button onClick={() => copy("irm x | iex")}>copy</button>;
}

function ConfirmButton() {
  const confirm = useConfirm();
  const [result, setResult] = useState("none");
  return (
    <>
      <button onClick={async () => setResult(String(await confirm({ title: "Xóa?", confirmLabel: "Xóa" })))}>ask</button>
      <output>{result}</output>
    </>
  );
}

describe("useCopy", () => {
  it("copies and shows the 'Đã copy' toast", async () => {
    const writes = stubClipboard();
    renderApp(<CopyButton />);
    await act(async () => fireEvent.click(screen.getByText("copy")));
    expect(writes).toEqual(["irm x | iex"]);
    expect(screen.getByRole("status").textContent).toContain("Đã copy");
  });
});

describe("useConfirm", () => {
  it("resolves true on confirm", async () => {
    renderApp(<ConfirmButton />);
    await act(async () => fireEvent.click(screen.getByText("ask")));
    expect(screen.getByRole("dialog", { name: "Xóa?" })).toBeTruthy();
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "Xóa" })));
    expect(screen.getByText("true")).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("resolves false on Escape", async () => {
    renderApp(<ConfirmButton />);
    await act(async () => fireEvent.click(screen.getByText("ask")));
    await act(async () => fireEvent.keyDown(document, { key: "Escape" }));
    expect(screen.getByText("false")).toBeTruthy();
  });
});
