import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, Navigate, useLocation, useNavigate, useParams } from "react-router";

import {
  api,
  type Diff,
  type Script,
  type SecretFinding,
  type UserBrief,
  type Version,
  type VersionMeta,
} from "../api/client";
import { CodeView } from "../components/CodeView";
import { useConfirm, useCopy, useToast } from "../components/feedback";
import { Markdown } from "../components/Markdown";
import { OneLiners } from "../components/OneLiners";
import { SharingPanel } from "../components/SharingPanel";
import { Alert, Badge, Button } from "../components/ui";
import { useConfig } from "../hooks/useConfig";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";
import { formatBytes, LANGUAGE_COLORS, LANGUAGE_LABELS, parseUnifiedDiff } from "../lib/scripts";

export function ScriptDetailPage() {
  const { slug = "" } = useParams();
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const justSaved = (location.state as { saved?: number } | null)?.saved;
  const [viewing, setViewing] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<"code" | "history">("code");
  const config = useConfig();
  const confirm = useConfirm();
  const toast = useToast();

  const script = useQuery({
    queryKey: ["script", slug],
    queryFn: () => api<Script>(`/api/scripts/by-slug/${encodeURIComponent(slug)}`),
    retry: false,
  });
  const s = script.data;
  useTitle(s?.name);
  const version = useQuery({
    queryKey: ["script-version", s?.id, viewing],
    queryFn: () => api<Version>(`/api/scripts/${s!.id}/versions/${viewing}`),
    enabled: !!s && viewing !== null && viewing !== s.current_version,
  });

  if (script.isError) return <Alert>{errorMessage(t, script.error)}</Alert>;
  if (!s) return <p>{t("common.loading")}</p>;
  // Former slugs keep working; show the canonical URL.
  if (s.slug !== slug) return <Navigate to={`/s/${s.slug}`} replace />;

  const shown: Version = viewing !== null && viewing !== s.current_version && version.data ? version.data : s.head;
  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);

  const refresh = (updated: Script) => {
    qc.setQueryData(["script", updated.slug], updated);
    qc.invalidateQueries({ queryKey: ["script-versions", updated.id] });
    qc.invalidateQueries({ queryKey: ["scripts"] });
  };

  const remove = async () => {
    if (!(await confirm({ title: t("script.deleteTitle"), body: t("script.confirmDelete", { name: s.name }), confirmLabel: t("users.delete"), danger: true }))) return;
    try {
      await api(`/api/scripts/${s.id}`, { method: "DELETE" });
      toast(t("script.deleted"));
      qc.invalidateQueries({ queryKey: ["scripts"] });
      navigate("/");
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start gap-2">
        <div className="mr-auto min-w-0">
          <h1 className="text-xl font-semibold">{s.name}</h1>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-sm text-zinc-500">
            <Badge color={LANGUAGE_COLORS[s.language]}>{LANGUAGE_LABELS[s.language]}</Badge>
            <Badge color={s.public_version ? "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200" : "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"}>
              {s.public_version ? t("visibility.publicV", { version: s.public_version }) : t("visibility.private")}
            </Badge>
            {s.access === "view" || s.access === "edit" ? (
              <Badge color="bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">{t(`sharing.perm.${s.access}`)}</Badge>
            ) : null}
            <span className="font-mono">/{s.slug}</span>
            <span>· v{s.current_version}</span>
            <span>· {s.owner.display_name}</span>
            {s.tags.map((x) => (
              <Link key={x} to={`/?tag=${encodeURIComponent(x)}`} className="text-indigo-600 hover:underline">
                #{x}
              </Link>
            ))}
          </div>
        </div>
        {s.can_edit && (
          <div className="flex flex-wrap gap-2">
            <Link to={`/s/${s.slug}/edit`}>
              <Button>{t("script.edit")}</Button>
            </Link>
            {s.can_manage && (
              <Button variant="danger" onClick={remove}>
                {t("users.delete")}
              </Button>
            )}
          </div>
        )}
      </div>

      {error && <Alert>{error}</Alert>}
      {justSaved && <Alert kind="ok">{t("script.saved", { version: justSaved })}</Alert>}
      <SecretWarning findings={shown.secret_findings} />

      {config.data && (
        <OneLiners
          key={shown.version}
          language={shown.language}
          slug={s.slug}
          version={shown.version}
          sha256={shown.sha256}
          rawBase={config.data.raw_base_url}
          // Anonymous fetch works only for an approved version of a public script.
          modes={shown.approved_at && s.public_version ? ["none", "token"] : ["token"]}
          downloadHref={`/api/scripts/${s.id}/versions/${shown.version}/download`}
        />
      )}

      {s.description && (
        <div className="rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
          <Markdown>{s.description}</Markdown>
        </div>
      )}

      <div role="tablist" className="flex gap-1 border-b border-zinc-200 text-sm dark:border-zinc-800">
        {(s.access === "public" ? (["code"] as const) : (["code", "history"] as const)).map((x) => (
          <button
            key={x}
            role="tab"
            aria-selected={tab === x}
            onClick={() => setTab(x)}
            className={`-mb-px border-b-2 px-3 py-2 ${tab === x ? "border-indigo-600 font-medium" : "border-transparent text-zinc-500"}`}
          >
            {t(`script.tab.${x}`)}
          </button>
        ))}
      </div>

      {tab === "code" ? (
        <div className="space-y-2">
          <VersionInfo v={shown} isHead={shown.version === s.current_version} scriptId={s.id} onBack={() => setViewing(null)} fmt={fmt} />
          <CodeView value={shown.content} language={shown.language} readOnly label={s.name} />
        </div>
      ) : (
        <History
          script={s}
          fmt={fmt}
          onView={(n) => {
            setViewing(n);
            setTab("code");
          }}
          onChanged={refresh}
        />
      )}

      {s.can_manage && <SharingPanel script={s} />}
      {s.can_manage && <TransferBox script={s} onDone={() => navigate("/")} />}
    </div>
  );
}

function SecretWarning({ findings }: { findings: SecretFinding[] }) {
  const { t } = useTranslation();
  if (!findings.length) return null;
  return (
    <Alert>
      <div className="font-medium">{t("script.secrets.title")}</div>
      <ul className="mt-1 list-disc pl-5">
        {findings.map((f) => (
          <li key={`${f.rule}:${f.line}`}>
            {t("script.secrets.line", { line: f.line })}: {t(`secretRules.${f.rule}`, { defaultValue: f.rule })}
          </li>
        ))}
      </ul>
      <div className="mt-1">{t("script.secrets.hint")}</div>
    </Alert>
  );
}

function VersionInfo({
  v,
  isHead,
  scriptId,
  onBack,
  fmt,
}: {
  v: Version;
  isHead: boolean;
  scriptId: string;
  onBack: () => void;
  fmt: (iso: string) => string;
}) {
  const { t } = useTranslation();
  const copy = useCopy();
  return (
    <div className="space-y-1 rounded-md bg-zinc-50 p-3 text-xs dark:bg-zinc-900">
      {!isHead && (
        <div className="flex items-center gap-2 text-amber-700 dark:text-amber-300">
          {t("script.viewingOld", { version: v.version })}
          <button onClick={onBack} className="underline">
            {t("script.backToLatest")}
          </button>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-zinc-600 dark:text-zinc-400">
        <span>v{v.version}</span>
        <span>{formatBytes(v.size_bytes)}</span>
        <span>{v.language === "powershell" || v.language === "batch" ? "CRLF" : "LF"}{v.bom ? " + BOM" : ""}</span>
        <span>
          {v.author?.display_name ?? t("script.deletedUser")} · {fmt(v.created_at)}
        </span>
        <a href={`/api/scripts/${scriptId}/versions/${v.version}/download`} className="text-indigo-600 hover:underline">
          {t("script.download")}
        </a>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">SHA-256</span>
        <code className="break-all font-mono">{v.sha256}</code>
        <button onClick={() => copy(v.sha256)} className="text-indigo-600 hover:underline">
          {t("script.copy")}
        </button>
      </div>
    </div>
  );
}

function History({
  script,
  fmt,
  onView,
  onChanged,
}: {
  script: Script;
  fmt: (iso: string) => string;
  onView: (n: number) => void;
  onChanged: (s: Script) => void;
}) {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const [pair, setPair] = useState<[number, number] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const versions = useQuery({
    queryKey: ["script-versions", script.id],
    queryFn: () => api<VersionMeta[]>(`/api/scripts/${script.id}/versions`),
  });
  const diff = useQuery({
    queryKey: ["script-diff", script.id, pair],
    queryFn: () => api<Diff>(`/api/scripts/${script.id}/diff?from=${pair![0]}&to=${pair![1]}`),
    enabled: pair !== null,
  });

  const rollback = async (n: number) => {
    if (!(await confirm({ title: t("script.rollback"), body: t("script.confirmRollback", { version: n }), confirmLabel: t("script.rollback") }))) return;
    try {
      onChanged(
        await api<Script>(`/api/scripts/${script.id}/rollback`, {
          method: "POST",
          body: { version: n, base_version: script.current_version },
        }),
      );
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  return (
    <div className="space-y-3">
      {error && <Alert>{error}</Alert>}
      <ul className="divide-y divide-zinc-200 rounded-lg border border-zinc-200 text-sm dark:divide-zinc-800 dark:border-zinc-800">
        {versions.data?.map((v) => (
          <li key={v.version} className="flex flex-wrap items-center gap-2 px-3 py-2">
            <span className="font-mono font-medium">v{v.version}</span>
            {v.version === script.current_version && (
              <Badge color="bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">{t("script.latest")}</Badge>
            )}
            {v.secret_findings.length > 0 && (
              <Badge color="bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">{t("script.secrets.badge")}</Badge>
            )}
            <span className="min-w-0 flex-1 truncate">{v.message || "—"}</span>
            <span className="text-xs text-zinc-500">
              {v.author?.display_name ?? t("script.deletedUser")} · {fmt(v.created_at)} ·{" "}
              <code title={v.sha256}>{v.sha256.slice(0, 12)}</code>
            </span>
            <div className="flex gap-1">
              <Button variant="ghost" onClick={() => onView(v.version)}>
                {t("script.view")}
              </Button>
              {v.version > 1 && (
                <Button variant="ghost" onClick={() => setPair([v.version - 1, v.version])}>
                  {t("script.diffPrev")}
                </Button>
              )}
              {v.version !== script.current_version && (
                <>
                  <Button variant="ghost" onClick={() => setPair([v.version, script.current_version])}>
                    {t("script.diffLatest")}
                  </Button>
                  {script.can_edit && (
                    <Button variant="ghost" onClick={() => rollback(v.version)}>
                      {t("script.rollback")}
                    </Button>
                  )}
                </>
              )}
            </div>
          </li>
        ))}
      </ul>
      {pair && diff.data && <DiffView diff={diff.data} onClose={() => setPair(null)} />}
    </div>
  );
}

const DIFF_STYLES = {
  add: "bg-green-50 text-green-800 dark:bg-green-950 dark:text-green-200",
  del: "bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-200",
  hunk: "bg-indigo-50 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300",
  meta: "text-zinc-500",
  ctx: "",
};

function DiffView({ diff, onClose }: { diff: Diff; onClose: () => void }) {
  const { t } = useTranslation();
  const lines = parseUnifiedDiff(diff.diff);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <span className="font-medium">
          v{diff.from_version} → v{diff.to_version}
        </span>
        <span className="text-green-700 dark:text-green-400">+{diff.added}</span>
        <span className="text-red-700 dark:text-red-400">−{diff.removed}</span>
        <button onClick={onClose} className="ml-auto text-indigo-600 hover:underline">
          {t("common.close")}
        </button>
      </div>
      {lines.length === 0 ? (
        <p className="text-sm text-zinc-500">{t("script.noDiff")}</p>
      ) : (
        <pre className="max-h-[60vh] overflow-auto rounded-md border border-zinc-200 font-mono text-xs dark:border-zinc-800">
          {lines.map((l, i) => (
            <div key={i} className={`whitespace-pre px-3 ${DIFF_STYLES[l.kind]}`}>
              {l.text || " "}
            </div>
          ))}
        </pre>
      )}
    </div>
  );
}

function TransferBox({ script, onDone }: { script: Script; onDone: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  const users = useQuery({
    queryKey: ["user-directory", q],
    queryFn: () => api<UserBrief[]>(`/api/users?${new URLSearchParams({ q })}`),
    enabled: open,
  });

  const transfer = async (u: UserBrief) => {
    if (!(await confirm({ title: t("script.transfer"), body: t("script.confirmTransfer", { name: script.name, user: u.email }), confirmLabel: t("script.transferTo"), danger: true }))) return;
    try {
      await api(`/api/scripts/${script.id}/transfer`, { method: "POST", body: { new_owner_id: u.id } });
      qc.invalidateQueries({ queryKey: ["script", script.slug] });
      qc.invalidateQueries({ queryKey: ["scripts"] });
      onDone();
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  if (!open) {
    return (
      <button onClick={() => setOpen(true)} className="text-sm text-zinc-500 hover:underline">
        {t("script.transfer")}…
      </button>
    );
  }
  return (
    <div className="space-y-2 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
      <h2 className="font-semibold">{t("script.transfer")}</h2>
      {error && <Alert>{error}</Alert>}
      <input
        type="search"
        autoFocus
        placeholder={t("users.search")}
        value={q}
        onChange={(e) => setQ(e.target.value)}
        className="w-full rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700"
      />
      <ul className="text-sm">
        {users.data
          ?.filter((u) => u.id !== script.owner.id)
          .map((u) => (
            <li key={u.id} className="flex items-center gap-2 py-1">
              <span className="mr-auto">
                {u.display_name} <span className="text-zinc-500">{u.email}</span>
              </span>
              <Button variant="ghost" onClick={() => transfer(u)}>
                {t("script.transferTo")}
              </Button>
            </li>
          ))}
      </ul>
      <Button variant="ghost" onClick={() => setOpen(false)}>
        {t("common.cancel")}
      </Button>
    </div>
  );
}
