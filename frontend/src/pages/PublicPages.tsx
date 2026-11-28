// Pages that work without signing in: public catalogue, public script, share-link view.

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router";

import { api, type Page, type PublicScript, type PublicScriptSummary } from "../api/client";
import { CodeView } from "../components/CodeView";
import { Markdown } from "../components/Markdown";
import { OneLiners } from "../components/OneLiners";
import { Alert, Badge } from "../components/ui";
import { useConfig } from "../hooks/useConfig";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";
import { dropHash } from "../lib/hashToken";
import { formatBytes, LANGUAGE_COLORS, LANGUAGE_LABELS } from "../lib/scripts";

export function PublicListPage() {
  const { t, i18n } = useTranslation();
  useTitle(t("public.title"));
  const [q, setQ] = useState("");
  const list = useQuery({
    queryKey: ["public-scripts", q],
    queryFn: () => api<Page<PublicScriptSummary>>(`/api/public/scripts?${new URLSearchParams(q ? { q } : {})}`),
    placeholderData: keepPreviousData,
    retry: false,
  });

  if (list.isError) return <Alert>{errorMessage(t, list.error)}</Alert>;
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">{t("public.title")}</h1>
      <input
        type="search"
        aria-label={t("public.search")}
        placeholder={t("public.search")}
        value={q}
        onChange={(e) => setQ(e.target.value)}
        className="w-full rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700"
      />
      {list.data?.items.length === 0 && <p className="py-8 text-center text-zinc-500">{t("public.empty")}</p>}
      <ul className="grid gap-3 md:grid-cols-2">
        {list.data?.items.map((s) => (
          <li key={s.slug}>
            <Link
              to={`/p/${s.slug}`}
              className="block h-full rounded-lg border border-zinc-200 p-4 hover:border-indigo-400 dark:border-zinc-800"
            >
              <div className="flex items-start gap-2">
                <span className="mr-auto font-medium">{s.name}</span>
                <Badge color={LANGUAGE_COLORS[s.language]}>{LANGUAGE_LABELS[s.language]}</Badge>
              </div>
              <div className="mt-1 font-mono text-xs text-zinc-500">
                /{s.slug} · v{s.version}
              </div>
              <div className="mt-2 text-xs text-zinc-500">
                {s.owner_name} · {new Date(s.updated_at).toLocaleDateString(i18n.language)}
              </div>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ScriptView({ s, shareToken }: { s: PublicScript; shareToken?: string }) {
  const { t } = useTranslation();
  useTitle(s.name);
  const config = useConfig();
  const v = s.version;
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">{s.name}</h1>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-sm text-zinc-500">
          <Badge color={LANGUAGE_COLORS[s.language]}>{LANGUAGE_LABELS[s.language]}</Badge>
          <span className="font-mono">/{s.slug}</span>
          <span>· v{v.version}</span>
          <span>· {s.owner_name}</span>
          <span>· {formatBytes(v.size_bytes)}</span>
        </div>
        <div className="mt-1 break-all font-mono text-xs text-zinc-500">SHA-256 {v.sha256}</div>
      </div>
      {config.data && (
        <OneLiners
          language={s.language}
          slug={s.slug}
          version={v.version}
          sha256={v.sha256}
          rawBase={config.data.raw_base_url}
          modes={["none"]}
          shareToken={shareToken}
        />
      )}
      {s.description && (
        <div className="rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
          <Markdown>{s.description}</Markdown>
        </div>
      )}
      <CodeView value={v.content} language={v.language} readOnly label={s.name} />
      {!shareToken && (
        <Link to="/public" className="text-sm text-indigo-600 hover:underline">
          ← {t("public.title")}
        </Link>
      )}
    </div>
  );
}

export function PublicScriptPage() {
  const { slug = "" } = useParams();
  const { t } = useTranslation();
  const s = useQuery({
    queryKey: ["public-script", slug],
    queryFn: () => api<PublicScript>(`/api/public/scripts/${encodeURIComponent(slug)}`),
    retry: false,
  });
  if (s.isError) return <Alert>{errorMessage(t, s.error)}</Alert>;
  if (!s.data) return <p>{t("common.loading")}</p>;
  return <ScriptView s={s.data} />;
}

export function SharedLinkPage() {
  const { slug = "" } = useParams();
  const { t } = useTranslation();
  // Token from the fragment (#t=...): never sent to servers, kept out of history.
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get("t") ?? "");
  const s = useQuery({
    queryKey: ["shared", slug, token],
    queryFn: () => api<PublicScript>("/api/shared", { method: "POST", body: { slug, token } }),
    enabled: token.length > 0,
    retry: false,
    staleTime: Infinity,
  });
  // Drop the token from the address bar once it worked (initialisers may run twice).
  useEffect(() => {
    if (s.data) dropHash();
  }, [s.data]);
  if (!token || s.isError) return <Alert>{t("errors.invalid_token")}</Alert>;
  if (!s.data) return <p>{t("common.loading")}</p>;
  return (
    <div className="space-y-3">
      <Alert kind="ok">{t("public.sharedNotice")}</Alert>
      <ScriptView s={s.data} shareToken={token} />
    </div>
  );
}
