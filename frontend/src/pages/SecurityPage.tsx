import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, type EnrollResult, type Me, type MfaStatus, type SessionRow } from "../api/client";
import { EmailEnroll, PasskeyEnroll, RecoveryCodes, TotpEnroll } from "../components/mfa";
import { Alert, Badge, Button, Field } from "../components/ui";
import { useMe } from "../hooks/useMe";
import { errorMessage } from "../lib/errors";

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
  if (!me) return null;
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <h1 className="text-2xl font-semibold">{t("security.title")}</h1>
      <ProfileSection me={me} />
      <TwoFactorSection />
      <PasswordSection />
      <EmailSection current={me.user.email} />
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

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["mfa-status"] });
    qc.invalidateQueries({ queryKey: ["me"] });
  };
  const enrolled = (r: EnrollResult) => {
    setAdding(null);
    if (r.recovery_codes) setCodes(r.recovery_codes);
    refresh();
  };
  const remove = (path: string) => {
    if (!confirm(t("mfa.confirmRemove"))) return;
    run(() => api(path, { method: "DELETE" })).then(refresh);
  };
  const regenerate = () => {
    if (!confirm(t("mfa.recovery.confirmRegenerate"))) return;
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
