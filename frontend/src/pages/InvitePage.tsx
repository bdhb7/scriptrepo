import { useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { api } from "../api/client";
import { Alert, Button, Card, Field } from "../components/ui";
import { errorMessage } from "../lib/errors";

// Token arrives in the URL fragment (#token=...), which browsers never send to servers.
function tokenFromHash(): string {
  return new URLSearchParams(window.location.hash.slice(1)).get("token") ?? "";
}

export function InvitePage() {
  const { t } = useTranslation();
  const [token] = useState(tokenFromHash);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const check = useQuery({
    queryKey: ["invite", token],
    queryFn: () =>
      api<{ email: string; display_name: string }>("/api/auth/invite/check", {
        method: "POST",
        body: { token },
      }),
    enabled: token.length > 0,
    retry: false,
  });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (password !== confirm) {
      setError(t("invite.mismatch"));
      return;
    }
    try {
      await api("/api/auth/invite/accept", { method: "POST", body: { token, password } });
      history.replaceState(null, "", window.location.pathname); // drop token from the URL
      setDone(true);
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  if (done) {
    return (
      <Card>
        <Alert kind="ok">{t("invite.done")}</Alert>
        <Link to="/login" className="mt-4 block text-indigo-600 hover:underline">
          {t("login.submit")}
        </Link>
      </Card>
    );
  }
  if (!token || check.isError) {
    return (
      <Card>
        <Alert>{t("errors.invalid_token")}</Alert>
      </Card>
    );
  }
  if (!check.data) return <Card>{t("common.loading")}</Card>;

  return (
    <Card>
      <form onSubmit={submit} className="space-y-4">
        <h1 className="text-xl font-semibold">{t("invite.title")}</h1>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">
          {t("invite.welcome", { name: check.data.display_name, email: check.data.email })}
        </p>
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
          {t("invite.submit")}
        </Button>
      </form>
    </Card>
  );
}
