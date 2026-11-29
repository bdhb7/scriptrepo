import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";

import { api } from "../api/client";
import { useConfig } from "../hooks/useConfig";
import { useMe } from "../hooks/useMe";
import { getThemePref, setThemePref, type ThemePref } from "../lib/theme";

const THEMES: ThemePref[] = ["light", "dark", "system"];
const THEME_ICONS: Record<ThemePref, string> = { light: "☀", dark: "☾", system: "◐" };

export function Layout() {
  const { t, i18n } = useTranslation();
  const { data: me } = useMe();
  const config = useConfig();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [theme, setTheme] = useState<ThemePref>(getThemePref());
  const [menuOpen, setMenuOpen] = useState(false);

  // Close the mobile menu whenever the route changes.
  useEffect(() => setMenuOpen(false), [location.pathname]);

  const logout = async () => {
    await api("/api/auth/logout", { method: "POST" });
    qc.clear(); // drop every cached response of the previous user
    qc.setQueryData(["me"], null);
    navigate("/login");
  };

  const cycleTheme = () => {
    const next = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
    setTheme(next);
    setThemePref(next);
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `block rounded px-2 py-1.5 md:py-1 ${isActive ? "bg-zinc-200 font-medium dark:bg-zinc-800" : "hover:bg-zinc-100 dark:hover:bg-zinc-900"}`;

  const publicOn = config.data?.public_scripts_enabled;
  const links = (
    <>
      {me && (
        <NavLink to="/" end className={navClass}>
          {t("nav.scripts")}
        </NavLink>
      )}
      {publicOn && (
        <NavLink to="/public" className={navClass}>
          {t("nav.public")}
        </NavLink>
      )}
      {me?.user.role === "admin" && (
        <>
          <NavLink to="/admin/users" className={navClass}>
            {t("nav.users")}
          </NavLink>
          <NavLink to="/admin/approvals" className={navClass}>
            {t("nav.approvals")}
          </NavLink>
          <NavLink to="/admin/audit" className={navClass}>
            {t("nav.audit")}
          </NavLink>
          <NavLink to="/admin/settings" className={navClass}>
            {t("nav.settings")}
          </NavLink>
        </>
      )}
    </>
  );

  return (
    <div className="flex min-h-screen flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-accent focus:px-3 focus:py-1 focus:text-accent-fg"
      >
        {t("nav.skip")}
      </a>
      <header className="sticky top-0 z-40 border-b border-zinc-200 bg-white/90 backdrop-blur dark:border-zinc-800 dark:bg-zinc-950/90">
        <div className="mx-auto flex max-w-6xl items-center gap-2 px-4 py-2 text-sm">
          <Link to={me ? "/" : publicOn ? "/public" : "/login"} className="mr-2 flex items-center gap-2 font-semibold">
            <img src="/favicon.svg" alt="" className="h-6 w-6 dark:invert" />
            {t("app.name")}
          </Link>
          <nav aria-label={t("nav.main")} className="hidden gap-1 md:flex">
            {links}
          </nav>
          <div className="ml-auto flex items-center gap-1">
            <button
              type="button"
              onClick={cycleTheme}
              title={`${t("theme.label")}: ${t(`theme.${theme}`)}`}
              aria-label={`${t("theme.label")}: ${t(`theme.${theme}`)}`}
              className="h-8 w-8 rounded text-base hover:bg-zinc-100 dark:hover:bg-zinc-900"
            >
              {THEME_ICONS[theme]}
            </button>
            <button
              type="button"
              onClick={() => i18n.changeLanguage(i18n.language === "vi" ? "en" : "vi")}
              aria-label={t("nav.language")}
              title={t("nav.language")}
              className="h-8 rounded px-2 font-medium hover:bg-zinc-100 dark:hover:bg-zinc-900"
            >
              {i18n.language === "vi" ? "EN" : "VI"}
            </button>
            {me ? (
              <>
                <NavLink to="/account/security" className={({ isActive }) => `${navClass({ isActive })} hidden max-w-48 truncate sm:block`} title={me.user.email}>
                  {me.user.display_name}
                </NavLink>
                <button onClick={logout} className="hidden rounded px-2 py-1 hover:bg-zinc-100 sm:block dark:hover:bg-zinc-900">
                  {t("nav.logout")}
                </button>
              </>
            ) : (
              <NavLink to="/login" className={navClass}>
                {t("login.submit")}
              </NavLink>
            )}
            {(me || publicOn) && (
              <button
                type="button"
                className="h-8 w-8 rounded text-lg hover:bg-zinc-100 md:hidden dark:hover:bg-zinc-900"
                aria-label={t("nav.menu")}
                aria-expanded={menuOpen}
                onClick={() => setMenuOpen((v) => !v)}
              >
                {menuOpen ? "×" : "☰"}
              </button>
            )}
          </div>
        </div>
        {menuOpen && (
          <nav aria-label={t("nav.main")} className="space-y-1 border-t border-zinc-200 px-4 py-2 text-sm md:hidden dark:border-zinc-800">
            {links}
            {me && (
              <>
                <NavLink to="/account/security" className={navClass}>
                  {t("security.title")}
                </NavLink>
                <button onClick={logout} className="block w-full rounded px-2 py-1.5 text-left hover:bg-zinc-100 dark:hover:bg-zinc-900">
                  {t("nav.logout")}
                </button>
              </>
            )}
          </nav>
        )}
      </header>
      <main id="main" tabIndex={-1} className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 outline-none">
        <Outlet />
      </main>
    </div>
  );
}
