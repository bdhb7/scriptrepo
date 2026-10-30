import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, setReauthHandler } from "../api/client";
import { errorMessage } from "../lib/errors";
import { Alert, Button, Field } from "./ui";

// Mounted once; the API client calls it whenever the server answers `sudo_required`.
export function ReauthDialog() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);

  useEffect(() => {
    setReauthHandler(
      () =>
        new Promise<boolean>((resolve) => {
          resolver.current = resolve;
          setPassword("");
          setError(null);
          setOpen(true);
        }),
    );
    return () => setReauthHandler(null);
  }, []);

  const close = (ok: boolean) => {
    setOpen(false);
    setPassword("");
    resolver.current?.(ok);
    resolver.current = null;
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api("/api/auth/reauth", { method: "POST", body: { password }, retry: false });
      qc.invalidateQueries({ queryKey: ["me"] });
      close(true);
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <form
        onSubmit={submit}
        className="w-full max-w-sm space-y-4 rounded-lg bg-white p-6 shadow-lg dark:bg-zinc-900"
      >
        <h2 className="text-lg font-semibold">{t("reauth.title")}</h2>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("reauth.body")}</p>
        {error && <Alert>{error}</Alert>}
        <Field
          label={t("login.password")}
          type="password"
          autoComplete="current-password"
          autoFocus
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => close(false)}>
            {t("reauth.cancel")}
          </Button>
          <Button type="submit">{t("reauth.submit")}</Button>
        </div>
      </form>
    </div>
  );
}
