import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";

import {
  api,
  type Script,
  type Share,
  type ShareLink,
  type ShareLinkCreated,
  type UserBrief,
} from "../api/client";
import { useConfig } from "../hooks/useConfig";
import { errorMessage } from "../lib/errors";
import { useConfirm, useCopy } from "./feedback";
import { Alert, Badge, Button, Field } from "./ui";

const select = "rounded-md border border-zinc-300 bg-transparent px-2 py-1 text-sm dark:border-zinc-700";

export function SharingPanel({ script }: { script: Script }) {
  const { t } = useTranslation();
  return (
    <section className="space-y-6 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
      <h2 className="font-semibold">{t("sharing.title")}</h2>
      <Visibility script={script} />
      <Shares script={script} />
      <Links script={script} />
    </section>
  );
}

function useRun() {
  const { t } = useTranslation();
  const [error, setError] = useState<string | null>(null);
  const run = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      return true;
    } catch (err) {
      setError(errorMessage(t, err));
      return false;
    }
  };
  return { run, error };
}

function Visibility({ script }: { script: Script }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const config = useConfig();
  const confirm = useConfirm();
  const { run, error } = useRun();
  const refresh = () => qc.invalidateQueries({ queryKey: ["script", script.slug] });
  const pending = script.pending_approval;
  const upToDate = script.public_version === script.current_version;

  return (
    <div className="space-y-2 text-sm">
      <h3 className="font-medium">{t("sharing.visibility")}</h3>
      {error && <Alert>{error}</Alert>}
      <p>
        {script.public_version
          ? t("sharing.isPublic", { version: script.public_version })
          : t("sharing.isPrivate")}
      </p>
      {pending && (
        <Alert kind="ok">
          {t("sharing.pending", { version: pending.version, kind: t(`approval.kind.${pending.kind}`) })}
        </Alert>
      )}
      {config.data && !config.data.public_scripts_enabled && <p className="text-zinc-500">{t("sharing.publicDisabled")}</p>}
      <div className="flex flex-wrap gap-2">
        {!pending && !upToDate && config.data?.public_scripts_enabled && (
          <Button variant="ghost" onClick={() => run(() => api(`/api/scripts/${script.id}/publish`, { method: "POST" })).then(refresh)}>
            {script.public_version ? t("sharing.requestUpdate", { version: script.current_version }) : t("sharing.requestPublish")}
          </Button>
        )}
        {pending && (
          <Button variant="ghost" onClick={() => run(() => api(`/api/scripts/${script.id}/approval/cancel`, { method: "POST" })).then(refresh)}>
            {t("sharing.cancelRequest")}
          </Button>
        )}
        {script.public_version && (
          <Button
            variant="danger"
            onClick={async () =>
              (await confirm({ title: t("sharing.unpublish"), body: t("sharing.confirmUnpublish"), confirmLabel: t("sharing.unpublish"), danger: true })) &&
              run(() => api(`/api/scripts/${script.id}/unpublish`, { method: "POST" })).then(refresh)
            }
          >
            {t("sharing.unpublish")}
          </Button>
        )}
      </div>
      <p className="text-xs text-zinc-500">{t("sharing.approvalHint")}</p>
    </div>
  );
}

function Shares({ script }: { script: Script }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { run, error } = useRun();
  const [q, setQ] = useState("");
  const [permission, setPermission] = useState<"view" | "edit">("view");
  const shares = useQuery({
    queryKey: ["shares", script.id],
    queryFn: () => api<Share[]>(`/api/scripts/${script.id}/shares`),
  });
  const users = useQuery({
    queryKey: ["user-directory", q],
    queryFn: () => api<UserBrief[]>(`/api/users?${new URLSearchParams({ q })}`),
    enabled: q.length >= 2,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["shares", script.id] });
  const put = (userId: string, perm: string) =>
    run(() => api(`/api/scripts/${script.id}/shares`, { method: "PUT", body: { user_id: userId, permission: perm } })).then(refresh);

  const taken = new Set([script.owner.id, ...(shares.data ?? []).map((s) => s.user.id)]);
  return (
    <div className="space-y-2 text-sm">
      <h3 className="font-medium">{t("sharing.people")}</h3>
      {error && <Alert>{error}</Alert>}
      <ul className="divide-y divide-zinc-200 dark:divide-zinc-800">
        {shares.data?.map((s) => (
          <li key={s.user.id} className="flex flex-wrap items-center gap-2 py-1.5">
            <span className="mr-auto">
              {s.user.display_name} <span className="text-zinc-500">{s.user.email}</span>
            </span>
            <select aria-label={t("sharing.permission")} value={s.permission} onChange={(e) => put(s.user.id, e.target.value)} className={select}>
              <option value="view">{t("sharing.perm.view")}</option>
              <option value="edit">{t("sharing.perm.edit")}</option>
            </select>
            <Button variant="ghost" onClick={() => run(() => api(`/api/scripts/${script.id}/shares/${s.user.id}`, { method: "DELETE" })).then(refresh)}>
              {t("mfa.remove")}
            </Button>
          </li>
        ))}
        {shares.data?.length === 0 && <li className="py-1.5 text-zinc-500">{t("sharing.nobody")}</li>}
      </ul>
      <div className="flex flex-wrap gap-2">
        <input
          type="search"
          placeholder={t("sharing.findUser")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="min-w-0 flex-1 rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 dark:border-zinc-700"
        />
        <select aria-label={t("sharing.permission")} value={permission} onChange={(e) => setPermission(e.target.value as "view" | "edit")} className={select}>
          <option value="view">{t("sharing.perm.view")}</option>
          <option value="edit">{t("sharing.perm.edit")}</option>
        </select>
      </div>
      {users.data
        ?.filter((u) => !taken.has(u.id))
        .map((u) => (
          <div key={u.id} className="flex items-center gap-2">
            <span className="mr-auto">
              {u.display_name} <span className="text-zinc-500">{u.email}</span>
            </span>
            <Button variant="ghost" onClick={() => put(u.id, permission).then(() => setQ(""))}>
              {t("sharing.add")}
            </Button>
          </div>
        ))}
    </div>
  );
}

function Links({ script }: { script: Script }) {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const config = useConfig();
  const { run, error } = useRun();
  const [label, setLabel] = useState("");
  const [days, setDays] = useState<number | "">("");
  const [created, setCreated] = useState<ShareLinkCreated | null>(null);
  const copy = useCopy();
  const links = useQuery({
    queryKey: ["share-links", script.id],
    queryFn: () => api<ShareLink[]>(`/api/scripts/${script.id}/links`),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["share-links", script.id] });
  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);
  const now = Date.now();

  const create = async (e: FormEvent) => {
    e.preventDefault();
    await run(async () => {
      setCreated(
        await api<ShareLinkCreated>(`/api/scripts/${script.id}/links`, {
          method: "POST",
          body: { label, days: days || undefined },
        }),
      );
      setLabel("");
      setDays("");
    });
    refresh();
  };

  return (
    <div className="space-y-2 text-sm">
      <h3 className="font-medium">{t("sharing.links")}</h3>
      {error && <Alert>{error}</Alert>}
      {created && (
        <Alert kind="ok">
          <div className="space-y-1">
            <div className="font-medium">{t("sharing.linkOnce")}</div>
            {[
              [t("sharing.webLink"), created.web_url],
              [t("sharing.rawLink"), created.raw_url],
            ].map(([name, value]) => (
              <div key={name} className="flex items-center gap-2">
                <span className="w-20 shrink-0">{name}</span>
                <code className="min-w-0 flex-1 truncate font-mono text-xs">{value}</code>
                <button type="button" className="underline" onClick={() => copy(value)}>
                  {t("script.copy")}
                </button>
              </div>
            ))}
            <button type="button" className="underline" onClick={() => setCreated(null)}>
              {t("common.close")}
            </button>
          </div>
        </Alert>
      )}
      <form onSubmit={create} className="flex flex-wrap items-end gap-2">
        <div className="min-w-0 flex-1">
          <Field label={t("sharing.linkLabel")} maxLength={100} value={label} onChange={(e) => setLabel(e.target.value)} />
        </div>
        <div className="w-32">
          <Field
            label={t("sharing.linkDays", { max: config.data?.share_link_max_days ?? 90 })}
            type="number"
            min={1}
            max={config.data?.share_link_max_days ?? 90}
            placeholder={String(config.data?.share_link_default_days ?? 7)}
            value={days}
            onChange={(e) => setDays(e.target.value ? Number(e.target.value) : "")}
          />
        </div>
        <Button type="submit">{t("sharing.createLink")}</Button>
      </form>
      <ul className="divide-y divide-zinc-200 dark:divide-zinc-800">
        {links.data?.map((l) => {
          const dead = l.revoked_at || new Date(l.expires_at).getTime() < now;
          return (
            <li key={l.id} className="flex flex-wrap items-center gap-2 py-1.5">
              <span className="mr-auto">{l.label || "—"}</span>
              {l.revoked_at ? (
                <Badge color="bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{t("sharing.revoked")}</Badge>
              ) : dead ? (
                <Badge color="bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{t("sharing.expired")}</Badge>
              ) : null}
              <span className="text-xs text-zinc-500">
                {t("sharing.linkStats", { count: l.access_count, expires: fmt(l.expires_at) })}
              </span>
              {!dead && (
                <Button variant="ghost" onClick={() => run(() => api(`/api/scripts/${script.id}/links/${l.id}`, { method: "DELETE" })).then(refresh)}>
                  {t("sharing.revoke")}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
