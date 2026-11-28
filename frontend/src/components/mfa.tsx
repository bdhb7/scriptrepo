import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, type EnrollResult } from "../api/client";
import { useCopy } from "./feedback";
import { errorMessage } from "../lib/errors";
import { createPasskey, webauthnSupported } from "../lib/webauthn";
import { Alert, Button, Field } from "./ui";

type Done = (result: EnrollResult) => void;

const codeInput = {
  inputMode: "numeric" as const,
  autoComplete: "one-time-code",
  pattern: "[0-9 ]{6,7}",
  maxLength: 7,
};

export function TotpEnroll({ onDone }: { onDone: Done }) {
  const { t } = useTranslation();
  const [setup, setSetup] = useState<{ secret: string; qr_svg: string } | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);

  const start = async () => {
    setError(null);
    try {
      setSetup(await api("/api/account/mfa/totp/setup", { method: "POST" }));
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      onDone(await api<EnrollResult>("/api/account/mfa/totp/confirm", { method: "POST", body: { code } }));
    } catch (err) {
      setError(errorMessage(t, err));
      setCode("");
    }
  };

  if (!setup) {
    return (
      <div className="space-y-2">
        {error && <Alert>{error}</Alert>}
        <Button onClick={start}>{t("mfa.totp.start")}</Button>
      </div>
    );
  }
  return (
    <form onSubmit={confirm} className="space-y-3">
      <p className="text-sm">{t("mfa.totp.scan")}</p>
      {/* Rendered as an image: the SVG cannot run script in an <img>. */}
      <img
        alt={t("mfa.totp.qrAlt")}
        className="h-48 w-48 rounded bg-white p-1"
        src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(setup.qr_svg)}`}
      />
      <details className="text-sm">
        <summary className="cursor-pointer text-zinc-500">{t("mfa.totp.manual")}</summary>
        <code className="mt-1 block break-all rounded bg-zinc-100 p-2 font-mono dark:bg-zinc-800">
          {setup.secret.match(/.{1,4}/g)?.join(" ")}
        </code>
      </details>
      {error && <Alert>{error}</Alert>}
      <Field label={t("mfa.code")} required autoFocus value={code} onChange={(e) => setCode(e.target.value)} {...codeInput} />
      <Button type="submit">{t("mfa.totp.confirm")}</Button>
    </form>
  );
}

export function PasskeyEnroll({ onDone }: { onDone: Done }) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!webauthnSupported()) return <Alert>{t("mfa.webauthn.unsupported")}</Alert>;

  const register = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { publicKey } = await api<{ publicKey: Record<string, unknown> }>(
        "/api/account/mfa/webauthn/register/options",
        { method: "POST" },
      );
      const credential = await createPasskey(publicKey);
      onDone(
        await api<EnrollResult>("/api/account/mfa/webauthn/register", {
          method: "POST",
          body: { credential, name: name.trim() || "Passkey" },
        }),
      );
    } catch (err) {
      setError(err instanceof DOMException ? t("mfa.webauthn.cancelled") : errorMessage(t, err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={register} className="space-y-3">
      {error && <Alert>{error}</Alert>}
      <Field
        label={t("mfa.webauthn.name")}
        placeholder="YubiKey, MacBook…"
        maxLength={64}
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <Button type="submit" disabled={busy}>
        {t("mfa.webauthn.add")}
      </Button>
    </form>
  );
}

export function EmailEnroll({ onDone }: { onDone: Done }) {
  const { t } = useTranslation();
  const [sent, setSent] = useState(false);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);

  const send = async () => {
    setError(null);
    try {
      await api("/api/account/mfa/email/setup", { method: "POST" });
      setSent(true);
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      onDone(await api<EnrollResult>("/api/account/mfa/email/confirm", { method: "POST", body: { code } }));
    } catch (err) {
      setError(errorMessage(t, err));
      setCode("");
    }
  };

  return (
    <form onSubmit={confirm} className="space-y-3">
      <p className="text-sm text-zinc-600 dark:text-zinc-400">{t("mfa.email.hint")}</p>
      {error && <Alert>{error}</Alert>}
      {!sent ? (
        <Button type="button" onClick={send}>
          {t("mfa.email.send")}
        </Button>
      ) : (
        <>
          <Field label={t("mfa.code")} required autoFocus value={code} onChange={(e) => setCode(e.target.value)} {...codeInput} />
          <div className="flex gap-2">
            <Button type="submit">{t("mfa.email.confirm")}</Button>
            <Button type="button" variant="ghost" onClick={send}>
              {t("mfa.email.resend")}
            </Button>
          </div>
        </>
      )}
    </form>
  );
}

export function RecoveryCodes({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const { t } = useTranslation();
  const [saved, setSaved] = useState(false);
  const copy = useCopy();
  const text = codes.join("\n");

  const download = () => {
    const url = URL.createObjectURL(new Blob([`ScriptRepo recovery codes\n\n${text}\n`], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "scriptrepo-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-3">
      <h3 className="font-semibold">{t("mfa.recovery.title")}</h3>
      <Alert kind="ok">{t("mfa.recovery.once")}</Alert>
      <ul className="grid grid-cols-2 gap-1 rounded bg-zinc-100 p-3 font-mono text-sm dark:bg-zinc-800">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="ghost" onClick={() => copy(text)}>
          {t("mfa.recovery.copy")}
        </Button>
        <Button type="button" variant="ghost" onClick={download}>
          {t("mfa.recovery.download")}
        </Button>
      </div>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        {t("mfa.recovery.saved")}
      </label>
      <Button type="button" disabled={!saved} onClick={onClose}>
        {t("mfa.recovery.continue")}
      </Button>
    </div>
  );
}
