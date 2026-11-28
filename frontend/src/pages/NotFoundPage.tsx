import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { useTitle } from "../lib/useTitle";

export function NotFoundPage() {
  const { t } = useTranslation();
  useTitle(t("notFound.title"));
  return (
    <div className="mx-auto mt-16 max-w-md space-y-3 text-center">
      <div className="font-mono text-5xl font-bold text-zinc-300 dark:text-zinc-700">404</div>
      <h1 className="text-xl font-semibold">{t("notFound.title")}</h1>
      <p className="text-sm text-zinc-500">{t("notFound.body")}</p>
      <Link to="/" className="inline-block text-indigo-600 hover:underline">
        {t("notFound.home")}
      </Link>
    </div>
  );
}
