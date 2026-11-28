import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { Language } from "../api/client";
import { copyText } from "../lib/clipboard";
import { type Auth, oneLiners, rawUrl } from "../lib/oneliners";
import { Alert } from "./ui";

type Props = {
  language: Language;
  slug: string;
  version: number;
  sha256: string;
  rawBase: string;
  // Which ways of fetching are possible for this viewer.
  modes: Auth[];
  shareToken?: string;
  downloadHref?: string;
};

function CopyRow({ label, command }: { label: string; command: string }) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  return (
    <div className="space-y-1">
      <div className="text-xs font-medium text-zinc-500">{label}</div>
      <div className="flex items-stretch gap-2">
        <code className="min-w-0 flex-1 overflow-x-auto whitespace-pre rounded-md bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100">
          {command}
        </code>
        <button
          type="button"
          onClick={async () => {
            if (await copyText(command)) {
              setDone(true);
              setTimeout(() => setDone(false), 1500);
            }
          }}
          className="shrink-0 rounded-md border border-zinc-300 px-3 text-xs font-medium hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-800"
        >
          {done ? t("script.copied") : t("script.copy")}
        </button>
      </div>
    </div>
  );
}

// One-liners first on the script page (spec 6), pinned to a version by default (10.1).
export function OneLiners({ language, slug, version, sha256, rawBase, modes, shareToken, downloadHref }: Props) {
  const { t } = useTranslation();
  const [auth, setAuth] = useState<Auth>(modes[0]);
  const [latest, setLatest] = useState(false);
  const url = rawUrl(rawBase, slug, latest ? null : version, shareToken);
  // A hash only makes sense for a pinned version: hide verify variants for "latest".
  const lines = oneLiners({ language, url, sha256, slug, auth }).filter(
    (l) => !latest || !l.id.startsWith("verify"),
  );

  return (
    <section className="space-y-3 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <h2 className="mr-auto font-semibold">{t("oneliner.title")}</h2>
        {modes.length > 1 && (
          <select
            aria-label={t("oneliner.access")}
            value={auth}
            onChange={(e) => setAuth(e.target.value as Auth)}
            className="rounded-md border border-zinc-300 bg-transparent px-2 py-1 text-sm dark:border-zinc-700"
          >
            {modes.map((m) => (
              <option key={m} value={m}>
                {t(`oneliner.auth.${m}`)}
              </option>
            ))}
          </select>
        )}
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={latest} onChange={(e) => setLatest(e.target.checked)} />
          {t("oneliner.latest")}
        </label>
      </div>
      {latest ? (
        <Alert>{t("oneliner.latestWarning")}</Alert>
      ) : (
        <p className="text-xs text-zinc-500">{t("oneliner.pinned", { version })}</p>
      )}
      {auth === "token" && <p className="text-xs text-zinc-500">{t("oneliner.tokenHint")}</p>}
      {lines.map((l) => (
        <CopyRow key={l.id} label={t(`oneliner.kind.${l.id}`)} command={l.command} />
      ))}
      {latest && <p className="text-xs text-zinc-500">{t("oneliner.verifyNeedsPin")}</p>}
      <div className="flex flex-wrap gap-3 text-sm">
        <CopyLink label={t("oneliner.copyUrl")} text={url} />
        {downloadHref && (
          <a href={downloadHref} className="text-indigo-600 hover:underline">
            {t("script.download")}
          </a>
        )}
      </div>
      <p className="text-xs text-amber-700 dark:text-amber-400">⚠ {t("oneliner.trust")}</p>
    </section>
  );
}

function CopyLink({ label, text }: { label: string; text: string }) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="text-indigo-600 hover:underline"
      onClick={async () => {
        if (await copyText(text)) {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        }
      }}
    >
      {done ? t("script.copied") : label}
    </button>
  );
}
