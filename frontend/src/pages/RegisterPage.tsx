import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { api } from "../api/client";
import { Alert, Button, Card, Field } from "../components/ui";
import { useConfig } from "../hooks/useConfig";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";

type Step = "details" | "code" | "done";

// Self-registration (when enabled by an admin): 1) email + name -> a 6-digit code is
// emailed, 2) code + password -> the account is created, then the user signs in.
export function RegisterPage() {
  const { t, i18n } = useTranslation();
  useTitle(t("register.title"));
  const config = useConfig();
  const [step, setStep] = useState<Step>("details");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const sendCode = async () => {
    setBusy(true);
    setError(null);
    try {
      await api("/api/auth/register/start", {
        method: "POST",
        body: { email, display_name: name, locale: i18n.language.startsWith("en") ? "en" : "vi" },
      });
      setStep("code");
      setInfo(t("register.codeSent", { email }));
    } catch (err) {
      setError(errorMessage(t, err));
    } finally {
      setBusy(false);
    }
  };

  const start = (e: FormEvent) => {
    e.preventDefault();
    void sendCode();
  };

  const complete = async (e: FormEvent) => {
    e.preventDefault();
    setInfo(null);
    if (password !== confirm) {
      setError(t("invite.mismatch"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api("/api/auth/register/complete", { method: "POST", body: { email, code, password } });
      setStep("done");
    } catch (err) {
      setError(errorMessage(t, err));
    } finally {
      setBusy(false);
    }
  };

  if (config.isLoading) return <Card>{t("common.loading")}</Card>;
  if (!config.data?.self_registration_enabled) {
    return (
      <Card>
        <Alert>{t("errors.registration_disabled")}</Alert>
        <Link to="/login" className="link mt-4 block">
          {t("login.submit")}
        </Link>
      </Card>
    );
  }

  if (step === "done") {
    return (
      <Card>
        <Alert kind="ok">{t("register.done")}</Alert>
        <Link to="/login" className="link mt-4 block">
          {t("login.submit")}
        </Link>
      </Card>
    );
  }

  if (step === "code") {
    return (
      <Card>
        <form onSubmit={complete} className="space-y-4">
          <h1 className="text-xl font-semibold">{t("register.title")}</h1>
          {info && <Alert kind="ok">{info}</Alert>}
          {error && <Alert>{error}</Alert>}
          <input type="email" hidden readOnly autoComplete="username" value={email} />
          <Field
            label={t("register.code")}
            required
            autoFocus
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9 ]{6,7}"
            maxLength={7}
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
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
          <Button type="submit" disabled={busy} className="w-full">
            {t("register.submit")}
          </Button>
          <div className="flex justify-between text-sm">
            <button type="button" className="link" onClick={() => { setStep("details"); setError(null); setInfo(null); }}>
              {t("register.changeEmail")}
            </button>
            <button type="button" className="link" disabled={busy} onClick={() => void sendCode()}>
              {t("register.resend")}
            </button>
          </div>
        </form>
      </Card>
    );
  }

  return (
    <Card>
      <form onSubmit={start} className="space-y-4">
        <h1 className="text-xl font-semibold">{t("register.title")}</h1>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("register.hint")}</p>
        {error && <Alert>{error}</Alert>}
        <Field
          label={t("login.email")}
          type="email"
          autoComplete="email"
          required
          autoFocus
          maxLength={254}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <Field
          label={t("register.name")}
          autoComplete="name"
          required
          maxLength={100}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button type="submit" disabled={busy} className="w-full">
          {t("register.sendCode")}
        </Button>
        <p className="text-center text-sm">
          {t("register.haveAccount")}{" "}
          <Link to="/login" className="link">
            {t("login.submit")}
          </Link>
        </p>
      </form>
    </Card>
  );
}
