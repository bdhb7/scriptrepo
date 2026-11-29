import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { api, type Approval, type Diff, type Version } from "../api/client";
import { CodeView } from "../components/CodeView";
import { Alert, Badge, Button, Field } from "../components/ui";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";
import { parseUnifiedDiff } from "../lib/scripts";

const DIFF_STYLES = {
  add: "bg-green-50 text-green-800 dark:bg-green-950 dark:text-green-200",
  del: "bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-200",
  hunk: "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
  meta: "text-zinc-500",
  ctx: "",
};

export function AdminApprovalsPage() {
  const { t, i18n } = useTranslation();
  useTitle(t("approval.title"));
  const [status, setStatus] = useState("pending");
  const list = useQuery({
    queryKey: ["approvals", status],
    queryFn: () => api<Approval[]>(`/api/admin/approvals?status=${status}`),
  });
  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-xl font-semibold">{t("approval.title")}</h1>
        <select
          aria-label={t("users.status")}
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-md border border-zinc-300 bg-transparent px-2 py-1.5 text-sm dark:border-zinc-700"
        >
          {["pending", "approved", "rejected", "cancelled", "superseded", "all"].map((x) => (
            <option key={x} value={x}>
              {t(`approval.status.${x}`)}
            </option>
          ))}
        </select>
      </div>
      {list.data?.length === 0 && <p className="py-8 text-center text-zinc-500">{t("approval.empty")}</p>}
      {list.data?.map((a) => <ApprovalCard key={a.id} a={a} fmt={fmt} />)}
    </div>
  );
}

function ApprovalCard({ a, fmt }: { a: Approval; fmt: (iso: string) => string }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const base = a.script.public_version;
  const diff = useQuery({
    queryKey: ["approval-diff", a.id],
    queryFn: () => api<Diff>(`/api/scripts/${a.script.id}/diff?from=${base}&to=${a.version}`),
    enabled: open && base !== null && base !== a.version,
  });
  const full = useQuery({
    queryKey: ["approval-version", a.id],
    queryFn: () => api<Version>(`/api/scripts/${a.script.id}/versions/${a.version}`),
    enabled: open,
  });

  const decide = async (action: "approve" | "reject") => {
    setError(null);
    try {
      await api(`/api/admin/approvals/${a.id}/${action}`, {
        method: "POST",
        body: action === "reject" ? { note } : undefined,
      });
      qc.invalidateQueries({ queryKey: ["approvals"] });
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  return (
    <div className="space-y-3 rounded-lg border border-zinc-200 p-4 text-sm dark:border-zinc-800">
      <div className="flex flex-wrap items-center gap-2">
        <Link to={`/s/${a.script.slug}`} className="font-medium link">
          {a.script.name}
        </Link>
        <span className="font-mono text-xs text-zinc-500">/{a.script.slug}</span>
        <Badge color="bg-zinc-200 text-zinc-800 dark:bg-zinc-700 dark:text-zinc-100">
          {t(`approval.kind.${a.kind}`)} v{a.version}
        </Badge>
        <Badge color="bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{t(`approval.status.${a.status}`)}</Badge>
        <span className="ml-auto text-xs text-zinc-500">
          {a.requested_by?.display_name ?? "—"} · {fmt(a.requested_at)}
        </span>
      </div>
      {a.sha256 && <div className="break-all font-mono text-xs text-zinc-500">SHA-256 {a.sha256}</div>}
      {a.secret_findings.length > 0 && <Alert>{t("script.secrets.title")}</Alert>}
      {a.decided_by && (
        <div className="text-xs text-zinc-500">
          {a.decided_by.display_name} · {a.decided_at && fmt(a.decided_at)} {a.note && `— ${a.note}`}
        </div>
      )}
      {error && <Alert>{error}</Alert>}
      <button className="link" onClick={() => setOpen((v) => !v)}>
        {open ? t("approval.hide") : base ? t("approval.showDiff", { from: base }) : t("approval.showContent")}
      </button>
      {open && diff.data && (
        <pre className="max-h-[50vh] overflow-auto rounded-md border border-zinc-200 font-mono text-xs dark:border-zinc-800">
          {parseUnifiedDiff(diff.data.diff).map((l, i) => (
            <div key={i} className={`whitespace-pre px-3 ${DIFF_STYLES[l.kind]}`}>
              {l.text || " "}
            </div>
          ))}
        </pre>
      )}
      {open && full.data && (!base || base === a.version) && (
        <CodeView value={full.data.content} language={full.data.language} readOnly maxHeight="50vh" />
      )}
      {a.status === "pending" && (
        <div className="flex flex-wrap items-end gap-2">
          <Button onClick={() => decide("approve")}>{t("approval.approve")}</Button>
          <div className="min-w-0 flex-1">
            <Field label={t("approval.note")} maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          <Button variant="danger" onClick={() => decide("reject")}>
            {t("approval.reject")}
          </Button>
        </div>
      )}
      <p className="text-xs text-zinc-500">{t("approval.rule")}</p>
    </div>
  );
}

type Settings = {
  public_scripts_enabled: boolean;
  enforce_mfa_all: boolean;
  version_retention: number;
  self_registration_enabled: boolean;
  self_registration_domains: string[];
};

export function AdminSettingsPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  useTitle(t("settings.title"));
  const current = useQuery({ queryKey: ["admin-settings"], queryFn: () => api<Settings>("/api/admin/settings") });
  const [form, setForm] = useState<Settings | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [to, setTo] = useState("");
  // Edited as free text (one domain per line or comma-separated); the server normalises it.
  const [domains, setDomains] = useState("");

  useEffect(() => {
    if (current.data) {
      setForm(current.data);
      setDomains(current.data.self_registration_domains.join("\n"));
    }
  }, [current.data]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const self_registration_domains = domains.split(/[\s,;]+/).filter(Boolean);
      const saved = await api<Settings>("/api/admin/settings", {
        method: "PUT",
        body: { ...form, self_registration_domains },
      });
      setForm(saved);
      setDomains(saved.self_registration_domains.join("\n"));
      qc.invalidateQueries({ queryKey: ["admin-settings"] });
      qc.invalidateQueries({ queryKey: ["config"] });
      setMsg({ ok: true, text: t("common.saved") });
    } catch (err) {
      setMsg({ ok: false, text: errorMessage(t, err) });
    }
  };

  const testEmail = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const r = await api<{ ok: boolean; error: string | null }>("/api/admin/settings/test-email", {
        method: "POST",
        body: { to },
      });
      setMsg(r.ok ? { ok: true, text: t("settings.emailSent", { to }) } : { ok: false, text: r.error ?? "" });
    } catch (err) {
      setMsg({ ok: false, text: errorMessage(t, err) });
    }
  };

  if (!form) return <p>{t("common.loading")}</p>;
  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <h1 className="text-xl font-semibold">{t("settings.title")}</h1>
      {msg && <Alert kind={msg.ok ? "ok" : "error"}>{msg.text}</Alert>}
      <form onSubmit={save} className="space-y-4 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            checked={form.public_scripts_enabled}
            onChange={(e) => setForm({ ...form, public_scripts_enabled: e.target.checked })}
          />
          <span>
            <span className="font-medium">{t("settings.public")}</span>
            <span className="block text-zinc-500">{t("settings.publicHint")}</span>
          </span>
        </label>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={form.enforce_mfa_all} onChange={(e) => setForm({ ...form, enforce_mfa_all: e.target.checked })} />
          <span>
            <span className="font-medium">{t("settings.mfa")}</span>
            <span className="block text-zinc-500">{t("settings.mfaHint")}</span>
          </span>
        </label>
        <fieldset className="space-y-2 rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              checked={form.self_registration_enabled}
              onChange={(e) => setForm({ ...form, self_registration_enabled: e.target.checked })}
            />
            <span>
              <span className="font-medium">{t("settings.registration")}</span>
              <span className="block text-zinc-500">{t("settings.registrationHint")}</span>
            </span>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium">{t("settings.registrationDomains")}</span>
            <textarea
              rows={3}
              value={domains}
              disabled={!form.self_registration_enabled}
              onChange={(e) => setDomains(e.target.value)}
              placeholder="example.com"
              className="w-full rounded-md border border-zinc-300 bg-white px-3 py-2 font-mono text-sm outline-none focus:ring-2 focus:ring-zinc-400 disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-900"
            />
            <span className="block text-xs text-zinc-500">{t("settings.registrationDomainsHint")}</span>
          </label>
        </fieldset>
        <Field
          label={t("settings.retention")}
          type="number"
          min={0}
          max={10000}
          value={form.version_retention}
          onChange={(e) => setForm({ ...form, version_retention: Number(e.target.value) })}
        />
        <p className="text-xs text-zinc-500">{t("settings.retentionHint")}</p>
        <Button type="submit">{t("common.save")}</Button>
      </form>
      <form onSubmit={testEmail} className="flex flex-wrap items-end gap-2 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
        <div className="min-w-0 flex-1">
          <Field label={t("settings.testEmail")} type="email" required value={to} onChange={(e) => setTo(e.target.value)} />
        </div>
        <Button type="submit" variant="ghost">
          {t("settings.send")}
        </Button>
      </form>
    </div>
  );
}
