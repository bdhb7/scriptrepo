import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp, stubFetch } from "../test/utils";
import { RegisterPage } from "./RegisterPage";

const config = (enabled: boolean) => ({
  public_base_url: "https://scripts.test",
  raw_base_url: "https://raw.scripts.test",
  public_scripts_enabled: true,
  self_registration_enabled: enabled,
  share_link_default_days: 7,
  share_link_max_days: 90,
  api_token_max_days: 365,
});

describe("RegisterPage", () => {
  it("explains that sign-up is off when disabled", async () => {
    stubFetch({ "/api/config": config(false) });
    renderApp(<RegisterPage />);
    expect(await screen.findByText(/tự đăng ký đang tắt/)).toBeTruthy();
  });

  it("sends a code, then creates the account with code + password", async () => {
    const calls = stubFetch({
      "/api/config": config(true),
      "/api/auth/register/start": { status: "accepted" },
      "/api/auth/register/complete": {},
    });
    renderApp(<RegisterPage />);
    fireEvent.change(await screen.findByLabelText("Email"), { target: { value: "a@example.com" } });
    fireEvent.change(screen.getByLabelText("Tên hiển thị"), { target: { value: "An" } });
    fireEvent.click(screen.getByRole("button", { name: "Gửi mã xác nhận" }));

    fireEvent.change(await screen.findByLabelText(/Mã xác nhận/), { target: { value: "123456" } });
    fireEvent.change(screen.getByLabelText(/Mật khẩu mới/), { target: { value: "a long passphrase here" } });
    fireEvent.change(screen.getByLabelText("Nhập lại mật khẩu"), { target: { value: "a long passphrase here" } });
    fireEvent.click(screen.getByRole("button", { name: "Tạo tài khoản" }));

    expect(await screen.findByText(/Đã tạo tài khoản/)).toBeTruthy();
    expect(calls.some((c) => c.startsWith("/api/auth/register/start"))).toBe(true);
    expect(calls.some((c) => c.startsWith("/api/auth/register/complete"))).toBe(true);
  });
});
