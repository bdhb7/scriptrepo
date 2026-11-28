import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";

import { api, type Page, type ScriptSummary } from "../api/client";
import { Badge, Button } from "../components/ui";
import { LANGUAGE_COLORS, LANGUAGE_LABELS, LANGUAGES } from "../lib/scripts";

const PAGE_SIZE = 25;
const select =
  "rounded-md border border-zinc-300 bg-transparent px-2 py-1.5 text-sm dark:border-zinc-700";

export function ScriptsPage() {
  const { t, i18n } = useTranslation();
  // Filters live in the URL so searches can be bookmarked and shared.
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const language = params.get("language") ?? "";
  const tag = params.get("tag") ?? "";
  const sort = params.get("sort") ?? "relevance";
  const scope = params.get("scope") ?? "all";
  const page = Number(params.get("page") ?? "1") || 1;
  const [draft, setDraft] = useState(q);

  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next, { replace: true });
  };

  // Debounce typing into the URL.
  useEffect(() => {
    const id = setTimeout(() => draft !== q && set("q", draft.trim()), 300);
    return () => clearTimeout(id);
  }, [draft]);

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
  const fmt = (iso: string) => new Date(iso).toLocaleDateString(i18n.language);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-xl font-semibold">{t("scripts.title")}</h1>
        <Link to="/scripts/new">
          <Button>{t("scripts.new")}</Button>
        </Link>
      </div>

      <div className="flex flex-wrap gap-2">
        <input
          type="search"
          aria-label={t("scripts.search")}
          placeholder={t("scripts.search")}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          className="min-w-0 flex-1 rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700"
        />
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
        <select aria-label={t("scripts.scope")} value={scope} onChange={(e) => set("scope", e.target.value === "all" ? "" : e.target.value)} className={select}>
          <option value="all">{t("scripts.scopeAll")}</option>
          <option value="mine">{t("scripts.scopeMine")}</option>
          <option value="shared">{t("scripts.scopeShared")}</option>
        </select>
        <select aria-label={t("scripts.sort")} value={sort} onChange={(e) => set("sort", e.target.value)} className={select}>
          <option value="relevance">{t("scripts.sortRelevance")}</option>
          <option value="updated">{t("scripts.sortUpdated")}</option>
          <option value="name">{t("scripts.sortName")}</option>
        </select>
      </div>

      {scripts.isLoading && <p>{t("common.loading")}</p>}
      {data && data.items.length === 0 && (
        <p className="py-8 text-center text-zinc-500">
          {q || language || tag || scope !== "all" ? t("scripts.noResults") : t("scripts.empty")}
        </p>
      )}

      <ul className="grid gap-3 md:grid-cols-2">
        {data?.items.map((s) => (
          <li key={s.id}>
            <Link
              to={`/s/${s.slug}`}
              className="block h-full rounded-lg border border-zinc-200 p-4 transition hover:border-indigo-400 dark:border-zinc-800 dark:hover:border-indigo-600"
            >
              <div className="flex items-start gap-2">
                <span className="mr-auto font-medium">{s.name}</span>
                <Badge color={LANGUAGE_COLORS[s.language]}>{LANGUAGE_LABELS[s.language]}</Badge>
                {s.public_version ? (
                  <Badge color="bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200">{t("visibility.public")}</Badge>
                ) : (
                  <Badge color="bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{t("visibility.private")}</Badge>
                )}
              </div>
              <div className="mt-1 font-mono text-xs text-zinc-500">/{s.slug} · v{s.current_version}</div>
              {s.tags.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {s.tags.map((x) => (
                    <span key={x} className="rounded bg-indigo-50 px-1.5 text-xs text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                      #{x}
                    </span>
                  ))}
                </div>
              )}
              <div className="mt-2 text-xs text-zinc-500">
                {s.owner.display_name} · {t("scripts.updated")} {fmt(s.updated_at)}
              </div>
            </Link>
          </li>
        ))}
      </ul>

      {pages > 1 && (
        <div className="flex items-center justify-center gap-2 text-sm">
          <Button variant="ghost" disabled={page <= 1} onClick={() => set("page", String(page - 1))}>
            ←
          </Button>
          <span>
            {page} / {pages}
          </span>
          <Button variant="ghost" disabled={page >= pages} onClick={() => set("page", String(page + 1))}>
            →
          </Button>
        </div>
      )}
    </div>
  );
}
