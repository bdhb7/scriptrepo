import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate, useSearchParams } from "react-router";

import { api, type Page, type ScriptSummary } from "../api/client";
import { Badge, Button } from "../components/ui";
import { LANGUAGE_COLORS, LANGUAGE_LABELS, LANGUAGES } from "../lib/scripts";
import { useTitle } from "../lib/useTitle";

const PAGE_SIZE = 25;
const VIEW_KEY = "sr-scripts-view";
const select =
  "rounded-md border border-zinc-300 bg-white px-2 py-1.5 text-sm dark:border-zinc-700 dark:bg-zinc-950";

type View = "cards" | "table";

function savedView(): View {
  try {
    return localStorage.getItem(VIEW_KEY) === "table" ? "table" : "cards";
  } catch {
    return "cards";
  }
}

function VisibilityBadge({ s }: { s: ScriptSummary }) {
  const { t } = useTranslation();
  return s.public_version ? (
    <Badge color="bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200">{t("visibility.public")}</Badge>
  ) : (
    <Badge color="bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{t("visibility.private")}</Badge>
  );
}

function Tags({ tags }: { tags: string[] }) {
  return (
    <span className="flex flex-wrap gap-1">
      {tags.map((x) => (
        <span key={x} className="rounded bg-indigo-50 px-1.5 text-xs text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
          #{x}
        </span>
      ))}
    </span>
  );
}

export function ScriptsPage() {
  const { t, i18n } = useTranslation();
  useTitle(t("scripts.title"));
  const navigate = useNavigate();
  // Filters live in the URL so searches can be bookmarked and shared.
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const language = params.get("language") ?? "";
  const tag = params.get("tag") ?? "";
  const sort = params.get("sort") ?? "relevance";
  const scope = params.get("scope") ?? "all";
  const page = Number(params.get("page") ?? "1") || 1;
  const [draft, setDraft] = useState(q);
  const [view, setView] = useState<View>(savedView);
  const searchRef = useRef<HTMLInputElement>(null);

  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next, { replace: true });
  };

  // Debounce typing into the URL.
  useEffect(() => {
    const id = setTimeout(() => draft.trim() !== q && set("q", draft.trim()), 300);
    return () => clearTimeout(id);
  }, [draft]);

  // "/" focuses the search box (unless already typing somewhere).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement;
      const typing = el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName);
      if (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey) {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const chooseView = (v: View) => {
    setView(v);
    try {
      localStorage.setItem(VIEW_KEY, v);
    } catch {
      /* ignore */
    }
  };

  const scripts = useQuery({
    queryKey: ["scripts", q, language, tag, sort, scope, page],
    queryFn: () => {
      const search = new URLSearchParams({ sort, scope, page: String(page), page_size: String(PAGE_SIZE) });
      if (q) search.set("q", q);
      if (language) search.set("language", language);
      if (tag) search.set("tag", tag);
      return api<Page<ScriptSummary>>(`/api/scripts?${search}`);
    },
    placeholderData: keepPreviousData,
  });
  const tags = useQuery({
    queryKey: ["script-tags"],
    queryFn: () => api<{ tag: string; count: number }[]>("/api/scripts/tags"),
  });

  const data = scripts.data;
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;
  const filtered = Boolean(q || language || tag || scope !== "all");
  const fmt = (iso: string) => new Date(iso).toLocaleDateString(i18n.language);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-xl font-semibold">{t("scripts.title")}</h1>
        <div role="group" aria-label={t("scripts.view")} className="flex overflow-hidden rounded-md border border-zinc-300 text-sm dark:border-zinc-700">
          {(["cards", "table"] as const).map((v) => (
            <button
              key={v}
              type="button"
              aria-pressed={view === v}
              onClick={() => chooseView(v)}
              className={`px-2.5 py-1 ${view === v ? "bg-zinc-200 dark:bg-zinc-800" : "hover:bg-zinc-100 dark:hover:bg-zinc-900"}`}
            >
              {v === "cards" ? "▦" : "☰"} <span className="sr-only sm:not-sr-only">{t(`scripts.view_${v}`)}</span>
            </button>
          ))}
        </div>
        <Link to="/scripts/new">
          <Button>+ {t("scripts.new")}</Button>
        </Link>
      </div>

      {/* Search always on top: sticks under the header while scrolling. */}
      <div className="sticky top-[49px] z-30 -mx-4 space-y-2 border-b border-zinc-200 bg-white/95 px-4 py-2 backdrop-blur dark:border-zinc-800 dark:bg-zinc-950/95">
        <div className="relative">
          <input
            ref={searchRef}
            type="search"
            aria-label={t("scripts.search")}
            placeholder={t("scripts.search")}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              // Enter on a single result opens it.
              if (e.key === "Enter" && data?.items.length === 1) navigate(`/s/${data.items[0].slug}`);
            }}
            className="w-full rounded-md border border-zinc-300 bg-white py-2 pl-3 pr-10 text-sm dark:border-zinc-700 dark:bg-zinc-900"
          />
          <kbd className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 rounded border border-zinc-300 px-1.5 text-xs text-zinc-400 sm:block dark:border-zinc-700">
            /
          </kbd>
        </div>
        <div className="flex flex-wrap gap-2">
          <select aria-label={t("scripts.scope")} value={scope} onChange={(e) => set("scope", e.target.value === "all" ? "" : e.target.value)} className={select}>
            <option value="all">{t("scripts.scopeAll")}</option>
            <option value="mine">{t("scripts.scopeMine")}</option>
            <option value="shared">{t("scripts.scopeShared")}</option>
          </select>
          <select aria-label={t("scripts.language")} value={language} onChange={(e) => set("language", e.target.value)} className={select}>
            <option value="">{t("scripts.allLanguages")}</option>
            {LANGUAGES.map((l) => (
              <option key={l} value={l}>
                {LANGUAGE_LABELS[l]}
              </option>
            ))}
          </select>
          <select aria-label={t("scripts.tag")} value={tag} onChange={(e) => set("tag", e.target.value)} className={select}>
            <option value="">{t("scripts.allTags")}</option>
            {tags.data?.map((x) => (
              <option key={x.tag} value={x.tag}>
                {x.tag} ({x.count})
              </option>
            ))}
          </select>
          <select aria-label={t("scripts.sort")} value={sort} onChange={(e) => set("sort", e.target.value)} className={select}>
            <option value="relevance">{t("scripts.sortRelevance")}</option>
            <option value="updated">{t("scripts.sortUpdated")}</option>
            <option value="name">{t("scripts.sortName")}</option>
          </select>
          {filtered && (
            <button
              type="button"
              className="text-sm text-indigo-600 hover:underline"
              onClick={() => {
                setDraft("");
                setParams({}, { replace: true });
              }}
            >
              {t("audit.clear")}
            </button>
          )}
          {data && <span className="ml-auto self-center text-xs text-zinc-500">{t("scripts.count", { count: data.total })}</span>}
        </div>
      </div>

      {scripts.isLoading && (
        <ul className="grid gap-3 md:grid-cols-2" aria-hidden="true">
          {Array.from({ length: 4 }, (_, i) => (
            <li key={i} className="h-24 animate-pulse rounded-lg bg-zinc-100 dark:bg-zinc-900" />
          ))}
        </ul>
      )}
      {data && data.items.length === 0 && (
        <div className="space-y-3 py-12 text-center text-zinc-500">
          <p>{filtered ? t("scripts.noResults") : t("scripts.empty")}</p>
          {!filtered && (
            <Link to="/scripts/new">
              <Button>+ {t("scripts.new")}</Button>
            </Link>
          )}
        </div>
      )}

      {view === "cards" ? (
        <ul className={`grid gap-3 md:grid-cols-2 ${scripts.isPlaceholderData ? "opacity-60" : ""}`}>
          {data?.items.map((s) => (
            <li key={s.id}>
              <Link
                to={`/s/${s.slug}`}
                className="block h-full rounded-lg border border-zinc-200 p-4 transition hover:border-indigo-400 focus-visible:outline-2 focus-visible:outline-indigo-500 dark:border-zinc-800 dark:hover:border-indigo-600"
              >
                <div className="flex items-start gap-2">
                  <span className="mr-auto font-medium">{s.name}</span>
                  <Badge color={LANGUAGE_COLORS[s.language]}>{LANGUAGE_LABELS[s.language]}</Badge>
                  <VisibilityBadge s={s} />
                </div>
                <div className="mt-1 font-mono text-xs text-zinc-500">/{s.slug} · v{s.current_version}</div>
                {s.tags.length > 0 && (
                  <div className="mt-2">
                    <Tags tags={s.tags} />
                  </div>
                )}
                <div className="mt-2 text-xs text-zinc-500">
                  {s.owner.display_name} · {t("scripts.updated")} {fmt(s.updated_at)}
                </div>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        data &&
        data.items.length > 0 && (
          <div className={`overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800 ${scripts.isPlaceholderData ? "opacity-60" : ""}`}>
            <table className="w-full text-left text-sm">
              <thead className="bg-zinc-50 text-xs uppercase text-zinc-500 dark:bg-zinc-900">
                <tr>
                  <th className="px-3 py-2">{t("editor.name")}</th>
                  <th className="px-3 py-2">{t("scripts.language")}</th>
                  <th className="hidden px-3 py-2 sm:table-cell">{t("sharing.visibility")}</th>
                  <th className="hidden px-3 py-2 lg:table-cell">{t("scripts.tag")}</th>
                  <th className="hidden px-3 py-2 md:table-cell">{t("scripts.owner")}</th>
                  <th className="hidden px-3 py-2 md:table-cell">{t("scripts.updatedCol")}</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((s) => (
                  <tr key={s.id} className="border-t border-zinc-200 hover:bg-zinc-50 dark:border-zinc-800 dark:hover:bg-zinc-900">
                    <td className="px-3 py-2">
                      <Link to={`/s/${s.slug}`} className="font-medium text-indigo-600 hover:underline dark:text-indigo-400">
                        {s.name}
                      </Link>
                      <div className="font-mono text-xs text-zinc-500">
                        /{s.slug} · v{s.current_version}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <Badge color={LANGUAGE_COLORS[s.language]}>{LANGUAGE_LABELS[s.language]}</Badge>
                    </td>
                    <td className="hidden px-3 py-2 sm:table-cell">
                      <VisibilityBadge s={s} />
                    </td>
                    <td className="hidden px-3 py-2 lg:table-cell">
                      <Tags tags={s.tags} />
                    </td>
                    <td className="hidden px-3 py-2 md:table-cell">{s.owner.display_name}</td>
                    <td className="hidden whitespace-nowrap px-3 py-2 text-xs md:table-cell">{fmt(s.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {pages > 1 && (
        <nav aria-label={t("scripts.pagination")} className="flex items-center justify-center gap-2 text-sm">
          <Button variant="ghost" disabled={page <= 1} onClick={() => set("page", String(page - 1))}>
            ←
          </Button>
          <span>
            {page} / {pages}
          </span>
          <Button variant="ghost" disabled={page >= pages} onClick={() => set("page", String(page + 1))}>
            →
          </Button>
        </nav>
      )}
    </div>
  );
}
