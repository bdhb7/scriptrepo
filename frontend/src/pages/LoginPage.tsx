import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, Navigate, useLocation, useNavigate } from "react-router";

import { api, type LoginResult } from "../api/client";
import { Alert, Button, Card, Field } from "../components/ui";
import { useConfig } from "../hooks/useConfig";
import { useMe } from "../hooks/useMe";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";
import { getPasskeyAssertion, webauthnSupported } from "../lib/webauthn";

type Method = "totp" | "webauthn" | "email" | "recovery";

export function LoginPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const { data: me } = useMe();
  const config = useConfig();
  useTitle(t("login.title"));
  // Only same-app paths: never an absolute URL from history state (open redirect).
  const wanted = (location.state as { from?: string } | null)?.from;
  const from = wanted?.startsWith("/") && !wanted.startsWith("//") ? wanted : "/";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [methods, setMethods] = useState<Method[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const finish = (result: LoginResult) => {
    if (result.status === "ok" && result.me) {
      qc.setQueryData(["me"], result.me);
      navigate(from, { replace: true });
    } else if (result.status === "mfa_setup_required") {
      navigate("/setup-2fa");
    } else {
      setMethods([...(result.methods as Method[]), "recovery"]);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      finish(await api<LoginResult>("/api/auth/login", { method: "POST", body: { email, password } }));
    } catch (err) {
      setError(errorMessage(t, err));
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  if (me && !methods) return <Navigate to={from} replace />;

  if (methods) {
    return (
      <SecondFactor
        methods={methods}
        onDone={finish}
        onRestart={() => {
          setMethods(null);
          setError(t("errors.mfa_session_expired"));
        }}
      />
    );
  }

  return (
    <Card>
      <form onSubmit={submit} className="space-y-4">
        <h1 className="text-xl font-semibold">{t("login.title")}</h1>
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
        <Field
          label={t("login.password")}
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Button type="submit" disabled={busy} className="w-full">
          {t("login.submit")}
        </Button>
        <Link to="/forgot-password" className="block text-center text-sm link">
          {t("login.forgot")}
        </Link>
        {config.data?.self_registration_enabled && (
          <p className="text-center text-sm">
            {t("login.noAccount")}{" "}
            <Link to="/register" className="link">
              {t("login.register")}
            </Link>
          </p>
        )}
      </form>
    </Card>
  );
}

function SecondFactor({
  methods,
  onDone,
  onRestart,
}: {
  methods: Method[];
  onDone: (r: LoginResult) => void;
  onRestart: () => void;
}) {
  const { t } = useTranslation();
  const [method, setMethod] = useState<Method>(methods[0]);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<LoginResult | void>) => {
    setBusy(true);
    setError(null);
    try {
      const result = await fn();
      if (result) onDone(result);
    } catch (err) {
      const code = (err as { code?: string }).code;
      if (code === "mfa_session_expired" || code === "not_authenticated") onRestart();
      else setError(err instanceof DOMException ? t("mfa.webauthn.cancelled") : errorMessage(t, err));
    } finally {
      setCode("");
      setBusy(false);
    }
  };

  const verifyCode = (e: FormEvent) => {
    e.preventDefault();
    run(() => api<LoginResult>("/api/auth/login/verify", { method: "POST", body: { method, code } }));
  };

  const passkey = () =>
    run(async () => {
      const { publicKey } = await api<{ publicKey: Record<string, unknown> }>(
        "/api/auth/login/webauthn/options",
        { method: "POST" },
      );
      const credential = await getPasskeyAssertion(publicKey);
      return api<LoginResult>("/api/auth/login/webauthn/verify", { method: "POST", body: { credential } });
    });

  const sendEmail = () =>
    run(async () => {
      await api("/api/auth/login/email-code", { method: "POST" });
      setInfo(t("mfa.email.sent"));
    });

  return (
    <Card>
      <div className="space-y-4">
        <h1 className="text-xl font-semibold">{t("mfa.title")}</h1>
        {methods.length > 1 && (
          <div role="tablist" className="flex flex-wrap gap-1 text-sm">
            {methods.map((m) => (
              <button
                key={m}
                role="tab"
                aria-selected={m === method}
                onClick={() => {
                  setMethod(m);
                  setError(null);
                  setInfo(null);
                }}
                className={`rounded px-2 py-1 ${m === method ? "bg-zinc-200 dark:bg-zinc-800" : "hover:bg-zinc-100 dark:hover:bg-zinc-900"}`}
              >
                {t(`mfa.method.${m}`)}
              </button>
            ))}
          </div>
        )}
        {error && <Alert>{error}</Alert>}
        {info && <Alert kind="ok">{info}</Alert>}

        {method === "webauthn" ? (
          webauthnSupported() ? (
            <Button onClick={passkey} disabled={busy} className="w-full">
              {t("mfa.webauthn.use")}
            </Button>
          ) : (
            <Alert>{t("mfa.webauthn.unsupported")}</Alert>
          )
        ) : (
          <form onSubmit={verifyCode} className="space-y-4">
            <p className="text-sm text-zinc-600 dark:text-zinc-400">{t(`mfa.prompt.${method}`)}</p>
            {method === "email" && (
              <Button type="button" variant="ghost" onClick={sendEmail} disabled={busy}>
                {t("mfa.email.send")}
              </Button>
            )}
            <Field
              key={method}
              label={method === "recovery" ? t("mfa.recovery.label") : t("mfa.code")}
              required
              autoFocus
              autoComplete="one-time-code"
              inputMode={method === "recovery" ? "text" : "numeric"}
              maxLength={method === "recovery" ? 16 : 7}
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
            <Button type="submit" disabled={busy} className="w-full">
              {t("mfa.verify")}
            </Button>
          </form>
        )}
      </div>
    </Card>
  );
}
