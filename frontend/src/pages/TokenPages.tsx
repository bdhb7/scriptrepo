// Pages opened from emailed links: forgot/reset password, confirm new email, emergency lock.

import { useQuery } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { api } from "../api/client";
import { Alert, Button, Card, Field } from "../components/ui";
import { errorMessage } from "../lib/errors";
import { dropHash, tokenFromHash } from "../lib/hashToken";

function Done({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <Card>
      <Alert kind="ok">{children}</Alert>
      <Link to="/login" className="mt-4 block text-indigo-600 hover:underline">
        {t("login.submit")}
      </Link>
    </Card>
  );
}

function useTokenCheck(path: string) {
  const [token] = useState(tokenFromHash);
  const check = useQuery({
    queryKey: [path, token],
    queryFn: () => api<{ email: string }>(path, { method: "POST", body: { token } }),
    enabled: token.length > 0,
    retry: false,
  });
  return { token, check, invalid: !token || check.isError };
}

export function ForgotPasswordPage() {
  const { t } = useTranslation();
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api("/api/auth/password/forgot", { method: "POST", body: { email } });
      setSent(true);
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  if (sent) return <Done>{t("forgot.sent")}</Done>;
  return (
    <Card>
      <form onSubmit={submit} className="space-y-4">
        <h1 className="text-xl font-semibold">{t("forgot.title")}</h1>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("forgot.body")}</p>
        {error && <Alert>{error}</Alert>}
        <Field
          label={t("login.email")}
          type="email"
          autoComplete="username"
          required
          autoFocus
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <Button type="submit" className="w-full">
          {t("forgot.submit")}
        </Button>
      </form>
    </Card>
  );
}

export function ResetPasswordPage() {
  const { t } = useTranslation();
  const { token, check, invalid } = useTokenCheck("/api/auth/password/reset/check");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (password !== confirm) {
      setError(t("invite.mismatch"));
      return;
    }
    try {
      await api("/api/auth/password/reset", { method: "POST", body: { token, password } });
      dropHash();
      setDone(true);
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  if (done) return <Done>{t("reset.done")}</Done>;
  if (invalid) return <Card><Alert>{t("errors.invalid_token")}</Alert></Card>;
  if (!check.data) return <Card>{t("common.loading")}</Card>;

  return (
    <Card>
      <form onSubmit={submit} className="space-y-4">
        <h1 className="text-xl font-semibold">{t("reset.title")}</h1>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">{check.data.email}</p>
        {error && <Alert>{error}</Alert>}
        <input type="email" hidden readOnly autoComplete="username" value={check.data.email} />
        <Field
          label={t("invite.password")}
          type="password"
          autoComplete="new-password"
          minLength={12}
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Field
          label={t("invite.confirm")}
          type="password"
          autoComplete="new-password"
          required
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
        />
        <Button type="submit" className="w-full">
          {t("reset.submit")}
        </Button>
      </form>
    </Card>
  );
}

export function ConfirmEmailPage() {
  const { t } = useTranslation();
  const [token] = useState(tokenFromHash);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);

  const confirm = async () => {
    try {
      const r = await api<{ email: string }>("/api/auth/email/confirm", { method: "POST", body: { token } });
      dropHash();
      setResult({ ok: true, text: t("emailChange.confirmed", { email: r.email }) });
    } catch (err) {
      setResult({ ok: false, text: errorMessage(t, err) });
    }
  };

  if (result?.ok) return <Done>{result.text}</Done>;
  if (!token) return <Card><Alert>{t("errors.invalid_token")}</Alert></Card>;
  return (
    <Card>
      <div className="space-y-4">
        <h1 className="text-xl font-semibold">{t("emailChange.confirmTitle")}</h1>
        {result && <Alert>{result.text}</Alert>}
        <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("emailChange.confirmBody")}</p>
        {/* Explicit click: link scanners in mail gateways must not confirm on their own. */}
        <Button onClick={confirm} className="w-full">
          {t("emailChange.confirmButton")}
        </Button>
      </div>
    </Card>
  );
}

export function EmergencyLockPage() {
  const { t } = useTranslation();
  const { token, check, invalid } = useTokenCheck("/api/auth/emergency-lock/check");
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const lock = async () => {
    try {
      await api("/api/auth/emergency-lock", { method: "POST", body: { token } });
      dropHash();
      setDone(true);
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  if (done) {
    return (
      <Card>
        <Alert kind="ok">{t("lock.done")}</Alert>
      </Card>
    );
  }
  if (invalid) return <Card><Alert>{t("errors.invalid_token")}</Alert></Card>;
  if (!check.data) return <Card>{t("common.loading")}</Card>;

  return (
    <Card>
      <div className="space-y-4">
        <h1 className="text-xl font-semibold">{t("lock.title")}</h1>
        <p className="text-sm">{t("lock.body", { email: check.data.email })}</p>
        {error && <Alert>{error}</Alert>}
        <Button variant="danger" onClick={lock} className="w-full">
          {t("lock.submit")}
        </Button>
      </div>
    </Card>
  );
}
