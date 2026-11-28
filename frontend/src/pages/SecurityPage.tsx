import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";

import {
  api,
  type ApiToken,
  type EnrollResult,
  type Me,
  type MfaStatus,
  type SessionRow,
} from "../api/client";
import { useConfirm, useCopy } from "../components/feedback";
import { EmailEnroll, PasskeyEnroll, RecoveryCodes, TotpEnroll } from "../components/mfa";
import { Alert, Badge, Button, Field } from "../components/ui";
import { useConfig } from "../hooks/useConfig";
import { useMe } from "../hooks/useMe";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
      <h2 className="text-lg font-semibold">{title}</h2>
      {children}
    </section>
  );
}

function useAction() {
  const { t } = useTranslation();
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const run = async (fn: () => Promise<unknown>, success?: string) => {
    setError(null);
    setOk(null);
    try {
      await fn();
      if (success) setOk(success);
      return true;
    } catch (err) {
      setError(errorMessage(t, err));
      return false;
    }
  };
  const feedback = (
    <>
      {error && <Alert>{error}</Alert>}
      {ok && <Alert kind="ok">{ok}</Alert>}
    </>
  );
  const fail = (msg: string) => {
    setOk(null);
    setError(msg);
  };
  return { run, feedback, fail };
}

const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "—");

export function SecurityPage() {
  const { t } = useTranslation();
  const { data: me } = useMe();
  useTitle(t("security.title"));
  if (!me) return null;
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <h1 className="text-2xl font-semibold">{t("security.title")}</h1>
      <ProfileSection me={me} />
      <TwoFactorSection />
      <PasswordSection />
      <EmailSection current={me.user.email} />
      <TokensSection />
      <SessionsSection />
    </div>
  );
}

function ProfileSection({ me }: { me: Me }) {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const [name, setName] = useState(me.user.display_name);
  const [locale, setLocale] = useState(me.user.locale);
  const { run, feedback } = useAction();

  const save = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const updated = await api<Me>("/api/account/profile", {
        method: "PATCH",
        body: { display_name: name, locale },
      });
      qc.setQueryData(["me"], updated);
      i18n.changeLanguage(locale);
    }, t("common.saved"));
  };

  return (
    <Section title={t("security.profile")}>
      <form onSubmit={save} className="grid gap-3 sm:grid-cols-2">
        <Field label={t("users.name")} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        <label className="block text-sm">
          <span className="mb-1 block font-medium">{t("security.emailLanguage")}</span>
          <select
            value={locale}
            onChange={(e) => setLocale(e.target.value)}
            className="w-full rounded-md border border-zinc-300 bg-white px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
          >
            <option value="vi">Tiếng Việt</option>
            <option value="en">English</option>
          </select>
        </label>
        <div className="sm:col-span-2 space-y-2">
          {feedback}
          <Button type="submit">{t("common.save")}</Button>
        </div>
      </form>
    </Section>
  );
}

function TwoFactorSection() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["mfa-status"], queryFn: () => api<MfaStatus>("/api/account/mfa") });
  const [adding, setAdding] = useState<"totp" | "webauthn" | "email" | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const { run, feedback } = useAction();
  const confirm = useConfirm();

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["mfa-status"] });
    qc.invalidateQueries({ queryKey: ["me"] });
  };
  const enrolled = (r: EnrollResult) => {
    setAdding(null);
    if (r.recovery_codes) setCodes(r.recovery_codes);
    refresh();
  };
  const remove = async (path: string) => {
    if (!(await confirm({ title: t("mfa.remove"), body: t("mfa.confirmRemove"), confirmLabel: t("mfa.remove"), danger: true }))) return;
    run(() => api(path, { method: "DELETE" })).then(refresh);
  };
  const regenerate = async () => {
    if (!(await confirm({ title: t("mfa.recovery.regenerate"), body: t("mfa.recovery.confirmRegenerate"), confirmLabel: t("mfa.recovery.regenerate") }))) return;
    run(async () => {
      const r = await api<{ recovery_codes: string[] }>("/api/account/mfa/recovery-codes", { method: "POST" });
      setCodes(r.recovery_codes);
      refresh();
    });
  };

  const s = status.data;
  if (!s) return <Section title={t("mfa.sectionTitle")}>{t("common.loading")}</Section>;
  if (codes) {
    return (
      <Section title={t("mfa.sectionTitle")}>
        <RecoveryCodes codes={codes} onClose={() => setCodes(null)} />
      </Section>
    );
  }

  const has = (m: string) => s.methods.includes(m as never);
  return (
    <Section title={t("mfa.sectionTitle")}>
      {s.enforced && !s.usable_methods.length && <Alert>{t("mfa.setup.why")}</Alert>}
      {feedback}
      <ul className="divide-y divide-zinc-200 text-sm dark:divide-zinc-800">
        <li className="flex flex-wrap items-center gap-2 py-2">
          <span className="font-medium">{t("mfa.method.totp")}</span>
          {has("totp") ? <Badge color="bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200">{t("mfa.on")}</Badge> : null}
          <span className="ml-auto" />
          {has("totp") ? (
            <Button variant="ghost" onClick={() => remove("/api/account/mfa/totp")}>{t("mfa.remove")}</Button>
          ) : (
            <Button variant="ghost" onClick={() => setAdding("totp")}>{t("mfa.add")}</Button>
          )}
        </li>
        <li className="space-y-2 py-2">
          <div className="flex items-center gap-2">
            <span className="font-medium">{t("mfa.method.webauthn")}</span>
            <span className="ml-auto" />
            <Button variant="ghost" onClick={() => setAdding("webauthn")}>{t("mfa.add")}</Button>
          </div>
          {s.passkeys.map((p) => (
            <div key={p.id} className="flex flex-wrap items-center gap-2 pl-4 text-zinc-600 dark:text-zinc-400">
              <span>🔑 {p.name}</span>
              <span className="text-xs">
                {t("mfa.webauthn.added")} {fmt(p.created_at)} · {t("mfa.webauthn.lastUsed")} {fmt(p.last_used_at)}
              </span>
              <span className="ml-auto" />
              <Button variant="ghost" onClick={() => remove(`/api/account/mfa/webauthn/${p.id}`)}>{t("mfa.remove")}</Button>
            </div>
          ))}
        </li>
        {(s.setup_methods.includes("email") || has("email")) && (
          <li className="flex flex-wrap items-center gap-2 py-2">
            <span className="font-medium">{t("mfa.method.email")}</span>
            {has("email") ? <Badge color="bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200">{t("mfa.on")}</Badge> : null}
            <span className="ml-auto" />
            {has("email") ? (
              <Button variant="ghost" onClick={() => remove("/api/account/mfa/email")}>{t("mfa.remove")}</Button>
            ) : (
              <Button variant="ghost" onClick={() => setAdding("email")}>{t("mfa.add")}</Button>
            )}
          </li>
        )}
        {s.methods.length > 0 && (
          <li className="flex flex-wrap items-center gap-2 py-2">
            <span className="font-medium">{t("mfa.recovery.title")}</span>
            <span className="text-zinc-500">{t("mfa.recovery.remaining", { count: s.recovery_codes_remaining })}</span>
            <span className="ml-auto" />
            <Button variant="ghost" onClick={regenerate}>{t("mfa.recovery.regenerate")}</Button>
          </li>
        )}
      </ul>
      {adding && (
        <div className="space-y-3 rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
          {adding === "totp" && <TotpEnroll onDone={enrolled} />}
          {adding === "webauthn" && <PasskeyEnroll onDone={enrolled} />}
          {adding === "email" && <EmailEnroll onDone={enrolled} />}
          <Button variant="ghost" onClick={() => setAdding(null)}>{t("common.cancel")}</Button>
        </div>
      )}
    </Section>
  );
}

function PasswordSection() {
  const { t } = useTranslation();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const { run, feedback, fail } = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (next !== repeat) {
      fail(t("invite.mismatch"));
      return;
    }
    const ok = await run(async () => {
      await api("/api/account/password", {
        method: "POST",
        body: { current_password: current, new_password: next },
      });
    }, t("security.passwordChanged"));
    if (ok) {
      setCurrent("");
      setNext("");
      setRepeat("");
    }
  };

  return (
    <Section title={t("security.password")}>
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-3">
        <Field label={t("security.currentPassword")} type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        <Field label={t("invite.password")} type="password" autoComplete="new-password" minLength={12} required value={next} onChange={(e) => setNext(e.target.value)} />
        <Field label={t("invite.confirm")} type="password" autoComplete="new-password" required value={repeat} onChange={(e) => setRepeat(e.target.value)} />
        <div className="space-y-2 sm:col-span-3">
          {feedback}
          <p className="text-xs text-zinc-500">{t("security.passwordHint")}</p>
          <Button type="submit">{t("security.changePassword")}</Button>
        </div>
      </form>
    </Section>
  );
}

function EmailSection({ current }: { current: string }) {
  const { t } = useTranslation();
  const [email, setEmail] = useState("");
  const { run, feedback } = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await run(() => api("/api/account/email", { method: "POST", body: { new_email: email } }),
      t("emailChange.sent", { email }))) setEmail("");
  };

  return (
    <Section title={t("emailChange.title")}>
      <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("emailChange.current", { email: current })}</p>
      <form onSubmit={submit} className="space-y-3">
        <Field label={t("emailChange.new")} type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        {feedback}
        <Button type="submit">{t("emailChange.submit")}</Button>
      </form>
    </Section>
  );
}

function SessionsSection() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api<SessionRow[]>("/api/account/sessions") });
  const { run, feedback } = useAction();
  const refresh = () => qc.invalidateQueries({ queryKey: ["sessions"] });

  return (
    <Section title={t("sessions.title")}>
      {feedback}
      <ul className="divide-y divide-zinc-200 text-sm dark:divide-zinc-800">
        {sessions.data?.map((s) => (
          <li key={s.id} className="flex flex-wrap items-center gap-2 py-2">
            <div className="min-w-0 flex-1">
              <div className="truncate" title={s.user_agent}>{s.user_agent || "—"}</div>
              <div className="text-xs text-zinc-500">
                {s.ip} · {t("sessions.lastSeen")} {fmt(s.last_seen_at)}
              </div>
            </div>
            {s.current ? (
              <Badge color="bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">{t("sessions.current")}</Badge>
            ) : (
              <Button variant="ghost" onClick={() => run(() => api(`/api/account/sessions/${s.id}`, { method: "DELETE" })).then(refresh)}>
                {t("sessions.revoke")}
              </Button>
            )}
          </li>
        ))}
      </ul>
      {(sessions.data?.length ?? 0) > 1 && (
        <Button variant="ghost" onClick={() => run(() => api("/api/account/sessions/revoke-others", { method: "POST" })).then(refresh)}>
          {t("sessions.revokeOthers")}
        </Button>
      )}
    </Section>
  );
}

function TokensSection() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const config = useConfig();
  const tokens = useQuery({ queryKey: ["api-tokens"], queryFn: () => api<ApiToken[]>("/api/account/tokens") });
  const [name, setName] = useState("");
  const [write, setWrite] = useState(false);
  const [days, setDays] = useState(90);
  const [created, setCreated] = useState<string | null>(null);
  const { run, feedback } = useAction();
  const copy = useCopy();
  const refresh = () => qc.invalidateQueries({ queryKey: ["api-tokens"] });
  const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString(i18n.language) : "—");
  const max = config.data?.api_token_max_days ?? 365;

  const create = async (e: FormEvent) => {
    e.preventDefault();
    await run(async () => {
      const r = await api<ApiToken & { token: string }>("/api/account/tokens", {
        method: "POST",
        body: { name, days, scopes: write ? ["scripts:read", "scripts:write"] : ["scripts:read"] },
      });
      setCreated(r.token);
      setName("");
    });
    refresh();
  };

  return (
    <Section title={t("tokens.title")}>
      <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("tokens.hint")}</p>
      {feedback}
      {created && (
        <Alert kind="ok">
          <div className="space-y-1">
            <div className="font-medium">{t("tokens.once")}</div>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 break-all font-mono text-xs">{created}</code>
              <button type="button" className="underline" onClick={() => copy(created)}>
                {t("script.copy")}
              </button>
            </div>
            <div className="text-xs">{t("tokens.usage")}</div>
            <button type="button" className="underline" onClick={() => setCreated(null)}>
              {t("common.close")}
            </button>
          </div>
        </Alert>
      )}
      <form onSubmit={create} className="grid gap-3 sm:grid-cols-[1fr_8rem_auto] sm:items-end">
        <Field label={t("tokens.name")} required maxLength={100} placeholder="laptop, ci-runner…" value={name} onChange={(e) => setName(e.target.value)} />
        <Field label={t("tokens.days", { max })} type="number" min={1} max={max} required value={days} onChange={(e) => setDays(Number(e.target.value))} />
        <Button type="submit">{t("tokens.create")}</Button>
        <label className="flex items-center gap-2 text-sm sm:col-span-3">
          <input type="checkbox" checked={write} onChange={(e) => setWrite(e.target.checked)} />
          {t("tokens.write")}
        </label>
      </form>
      <ul className="divide-y divide-zinc-200 text-sm dark:divide-zinc-800">
        {tokens.data?.map((tok) => {
          const dead = tok.revoked_at || new Date(tok.expires_at).getTime() < Date.now();
          return (
            <li key={tok.id} className="flex flex-wrap items-center gap-2 py-2">
              <div className="min-w-0 flex-1">
                <div>
                  <span className="font-medium">{tok.name}</span>{" "}
                  <code className="text-xs text-zinc-500">{tok.prefix}…</code>{" "}
                  {tok.scopes.map((sc) => (
                    <Badge key={sc} color="bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{sc}</Badge>
                  ))}
                </div>
                <div className="text-xs text-zinc-500">
                  {t("tokens.expires")} {fmt(tok.expires_at)} · {t("tokens.lastUsed")} {fmt(tok.last_used_at)}
                  {tok.last_used_ip ? ` (${tok.last_used_ip})` : ""}
                </div>
              </div>
              {dead ? (
                <Badge color="bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                  {tok.revoked_at ? t("sharing.revoked") : t("sharing.expired")}
                </Badge>
              ) : (
                <Button variant="ghost" onClick={() => run(() => api(`/api/account/tokens/${tok.id}`, { method: "DELETE" })).then(refresh)}>
                  {t("sharing.revoke")}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
