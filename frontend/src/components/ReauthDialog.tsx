import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, type Me, setReauthHandler } from "../api/client";
import { errorMessage } from "../lib/errors";
import { getPasskeyAssertion, webauthnSupported } from "../lib/webauthn";
import { Alert, Button, Field } from "./ui";

type Mode = "password" | "totp" | "webauthn";

// Mounted once; the API client calls it whenever the server answers `sudo_required`.
export function ReauthDialog() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<Mode>("password");
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);

  useEffect(() => {
    setReauthHandler(
      () =>
        new Promise<boolean>((resolve) => {
          resolver.current = resolve;
          setValue("");
          setError(null);
          setMode("password");
          setOpen(true);
        }),
    );
    return () => setReauthHandler(null);
  }, []);

  const methods = qc.getQueryData<Me>(["me"])?.user.mfa_methods ?? [];
  const modes: Mode[] = ["password"];
  if (methods.includes("totp")) modes.push("totp");
  if (methods.includes("webauthn") && webauthnSupported()) modes.push("webauthn");

  const close = (ok: boolean) => {
    setOpen(false);
    setValue("");
    resolver.current?.(ok);
    resolver.current = null;
  };

  const attempt = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      qc.invalidateQueries({ queryKey: ["me"] });
      close(true);
    } catch (err) {
      setError(err instanceof DOMException ? t("mfa.webauthn.cancelled") : errorMessage(t, err));
      setValue("");
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const body = mode === "password" ? { password: value } : { code: value };
    attempt(() => api("/api/auth/reauth", { method: "POST", body, retry: false }));
  };

  const passkey = () =>
    attempt(async () => {
      const { publicKey } = await api<{ publicKey: Record<string, unknown> }>(
        "/api/auth/reauth/webauthn/options",
        { method: "POST", retry: false },
      );
      const credential = await getPasskeyAssertion(publicKey);
      await api("/api/auth/reauth/webauthn/verify", { method: "POST", body: { credential }, retry: false });
    });

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <form
        onSubmit={submit}
        className="w-full max-w-sm space-y-4 rounded-lg bg-white p-6 shadow-lg dark:bg-zinc-900"
      >
        <h2 className="text-lg font-semibold">{t("reauth.title")}</h2>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("reauth.body")}</p>
        {modes.length > 1 && (
          <div className="flex gap-1 text-sm">
            {modes.map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => {
                  setMode(m);
                  setValue("");
                  setError(null);
                }}
                className={`rounded px-2 py-1 ${m === mode ? "bg-zinc-200 dark:bg-zinc-800" : "hover:bg-zinc-100 dark:hover:bg-zinc-800"}`}
              >
                {m === "password" ? t("login.password") : t(`mfa.method.${m}`)}
              </button>
            ))}
          </div>
        )}
        {error && <Alert>{error}</Alert>}
        {mode === "webauthn" ? (
          <Button type="button" onClick={passkey} className="w-full">
            {t("mfa.webauthn.use")}
          </Button>
        ) : (
          <Field
            key={mode}
            label={mode === "password" ? t("login.password") : t("mfa.code")}
            type={mode === "password" ? "password" : "text"}
            autoComplete={mode === "password" ? "current-password" : "one-time-code"}
            inputMode={mode === "password" ? undefined : "numeric"}
            autoFocus
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => close(false)}>
            {t("reauth.cancel")}
          </Button>
          {mode !== "webauthn" && <Button type="submit">{t("reauth.submit")}</Button>}
        </div>
      </form>
    </div>
  );
}
