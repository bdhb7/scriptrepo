import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, NavLink, Outlet, useNavigate } from "react-router";

import { api } from "../api/client";
import { useConfig } from "../hooks/useConfig";
import { useMe } from "../hooks/useMe";
import { getThemePref, setThemePref, type ThemePref } from "../lib/theme";

export function Layout() {
  const { t, i18n } = useTranslation();
  const { data: me } = useMe();
  const config = useConfig();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [theme, setTheme] = useState<ThemePref>(getThemePref());

  const logout = async () => {
    await api("/api/auth/logout", { method: "POST" });
    qc.setQueryData(["me"], null);
    navigate("/login");
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `rounded px-2 py-1 ${isActive ? "bg-zinc-200 dark:bg-zinc-800" : "hover:bg-zinc-100 dark:hover:bg-zinc-900"}`;

  return (
    <div className="min-h-screen">
      <header className="border-b border-zinc-200 dark:border-zinc-800">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 px-4 py-2 text-sm">
          <Link to="/" className="font-semibold">
            {t("app.name")}
          </Link>
          {me && (
            <nav className="flex gap-1">
              <NavLink to="/" end className={navClass}>
                {t("nav.scripts")}
              </NavLink>
              {config.data?.public_scripts_enabled && (
                <NavLink to="/public" className={navClass}>
                  {t("nav.public")}
                </NavLink>
              )}
              {me.user.role === "admin" && (
                <>
                  <NavLink to="/admin/users" className={navClass}>
                    {t("nav.users")}
                  </NavLink>
                  <NavLink to="/admin/approvals" className={navClass}>
                    {t("nav.approvals")}
                  </NavLink>
                  <NavLink to="/admin/settings" className={navClass}>
                    {t("nav.settings")}
                  </NavLink>
                </>
              )}
            </nav>
          )}
          {!me && config.data?.public_scripts_enabled && (
            <nav className="flex gap-1">
              <NavLink to="/public" className={navClass}>
                {t("nav.public")}
              </NavLink>
              <NavLink to="/login" className={navClass}>
                {t("login.submit")}
              </NavLink>
            </nav>
          )}
          <div className="ml-auto flex items-center gap-2">
            <select
              aria-label="Theme"
              value={theme}
              onChange={(e) => {
                const v = e.target.value as ThemePref;
                setTheme(v);
                setThemePref(v);
              }}
              className="rounded border border-zinc-300 bg-transparent px-1 py-0.5 dark:border-zinc-700"
            >
              {(["light", "dark", "system"] as const).map((v) => (
                <option key={v} value={v} className="text-zinc-900">
                  {t(`theme.${v}`)}
                </option>
              ))}
            </select>
            <select
              aria-label="Language"
              value={i18n.language}
              onChange={(e) => i18n.changeLanguage(e.target.value)}
              className="rounded border border-zinc-300 bg-transparent px-1 py-0.5 dark:border-zinc-700"
            >
              <option value="vi" className="text-zinc-900">VI</option>
              <option value="en" className="text-zinc-900">EN</option>
            </select>
            {me && (
              <>
                <NavLink to="/account/security" className={navClass} title={t("security.title")}>
                  <span className="hidden sm:inline">{me.user.email}</span>
                  <span className="sm:hidden">{t("security.short")}</span>
                </NavLink>
                <button onClick={logout} className="rounded px-2 py-1 hover:bg-zinc-100 dark:hover:bg-zinc-900">
                  {t("nav.logout")}
                </button>
              </>
            )}
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        <Outlet />
      </main>
    </div>
  );
}
