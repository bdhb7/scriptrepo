import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate, useParams } from "react-router";

import { api, ApiError, type Language, type Script } from "../api/client";
import { CodeView } from "../components/CodeView";
import { Alert, Button, Field } from "../components/ui";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";
import { LANGUAGE_LABELS, LANGUAGES } from "../lib/scripts";

type Form = {
  name: string;
  slug: string;
  description: string;
  language: Language;
  tags: string;
  bom: boolean;
  content: string;
  message: string;
};

const EMPTY: Form = {
  name: "",
  slug: "",
  description: "",
  language: "bash",
  tags: "",
  bom: false,
  content: "#!/usr/bin/env bash\nset -euo pipefail\n\n",
  message: "",
};

export function ScriptEditPage() {
  const { slug } = useParams();
  const editing = slug !== undefined;
  const { t } = useTranslation();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState<Form>(EMPTY);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useTitle(editing ? t("editor.editTitle") : t("editor.newTitle"));

  const existing = useQuery({
    queryKey: ["script", slug],
    queryFn: () => api<Script>(`/api/scripts/by-slug/${encodeURIComponent(slug!)}`),
    enabled: editing,
    retry: false,
  });

  useEffect(() => {
    const s = existing.data;
    if (s) {
      setForm({
        name: s.name,
        slug: s.slug,
        description: s.description,
        language: s.language,
        tags: s.tags.join(", "),
        bom: s.bom,
        content: s.head.content,
        message: "",
      });
    }
  }, [existing.data]);

  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => ({ ...f, [key]: value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const tags = form.tags.split(",").map((x) => x.trim()).filter(Boolean);
    const bom = form.language === "powershell" && form.bom;
    try {
      let saved: Script;
      if (editing && existing.data) {
        const s = existing.data;
        const body: Record<string, unknown> = {
          name: form.name,
          description: form.description,
          tags,
          language: form.language,
          bom,
          message: form.message,
          base_version: s.current_version,
        };
        if (form.slug !== s.slug) body.slug = form.slug;
        if (form.content !== s.head.content.replace(/\r\n/g, "\n")) body.content = form.content;
        saved = await api<Script>(`/api/scripts/${s.id}`, { method: "PATCH", body });
      } else {
        saved = await api<Script>("/api/scripts", {
          method: "POST",
          body: {
            name: form.name,
            slug: form.slug.trim() || undefined,
            description: form.description,
            language: form.language,
            tags,
            bom,
            content: form.content,
            message: form.message,
          },
        });
      }
      qc.invalidateQueries({ queryKey: ["scripts"] });
      qc.invalidateQueries({ queryKey: ["script-tags"] });
      qc.setQueryData(["script", saved.slug], saved);
      navigate(`/s/${saved.slug}`, { state: { saved: saved.saved_version } });
    } catch (err) {
      setError(
        err instanceof ApiError && err.code === "version_conflict"
          ? t("errors.version_conflict")
          : errorMessage(t, err),
      );
    } finally {
      setBusy(false);
    }
  };

  if (editing && existing.isError) return <Alert>{errorMessage(t, existing.error)}</Alert>;
  if (editing && !existing.data) return <p>{t("common.loading")}</p>;

  return (
    <form onSubmit={submit} className="mx-auto max-w-5xl space-y-4">
      <h1 className="text-xl font-semibold">{editing ? t("editor.editTitle") : t("editor.newTitle")}</h1>
      {error && <Alert>{error}</Alert>}

      <div className="grid gap-3 md:grid-cols-2">
        <Field label={t("editor.name")} required maxLength={200} value={form.name} onChange={(e) => set("name", e.target.value)} />
        <Field
          label={t("editor.slug")}
          placeholder={editing ? undefined : t("editor.slugAuto")}
          pattern="[a-z0-9]([a-z0-9\-]{0,98}[a-z0-9])?"
          maxLength={100}
          value={form.slug}
          onChange={(e) => set("slug", e.target.value.toLowerCase())}
        />
        <label className="block text-sm">
          <span className="mb-1 block font-medium">{t("scripts.language")}</span>
          <select
            value={form.language}
            onChange={(e) => set("language", e.target.value as Language)}
            className="w-full rounded-md border border-zinc-300 bg-white px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
          >
            {LANGUAGES.map((l) => (
              <option key={l} value={l}>
                {LANGUAGE_LABELS[l]}
              </option>
            ))}
          </select>
        </label>
        <Field label={t("editor.tags")} placeholder="linux, backup" value={form.tags} onChange={(e) => set("tags", e.target.value)} />
      </div>
      {editing && form.slug !== existing.data?.slug && <Alert kind="ok">{t("editor.slugChangeHint")}</Alert>}

      <p className="text-xs text-zinc-500">{t(`editor.eol.${form.language}`)}</p>
      {form.language === "powershell" && (
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.bom} onChange={(e) => set("bom", e.target.checked)} />
          {t("editor.bom")}
        </label>
      )}

      <CodeView value={form.content} language={form.language} onChange={(v) => set("content", v)} minHeight="20rem" label={t("editor.content")} />

      <label className="block text-sm">
        <span className="mb-1 block font-medium">{t("editor.description")}</span>
        <textarea
          rows={5}
          maxLength={20000}
          value={form.description}
          onChange={(e) => set("description", e.target.value)}
          className="w-full rounded-md border border-zinc-300 bg-white px-3 py-2 font-mono text-sm dark:border-zinc-700 dark:bg-zinc-900"
        />
      </label>

      <Field label={t("editor.message")} maxLength={200} placeholder={t("editor.messageHint")} value={form.message} onChange={(e) => set("message", e.target.value)} />

      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          {t("common.save")}
        </Button>
        <Link to={editing ? `/s/${slug}` : "/"}>
          <Button type="button" variant="ghost">
            {t("common.cancel")}
          </Button>
        </Link>
      </div>
    </form>
  );
}
