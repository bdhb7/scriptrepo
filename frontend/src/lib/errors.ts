import type { TFunction } from "i18next";

import { ApiError } from "../api/client";

export function errorMessage(t: TFunction, err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === "weak_password" && Array.isArray(err.detail.errors)) {
      return (err.detail.errors as string[]).map((c) => t(`errors.${c}`)).join(" ");
    }
    const key = `errors.${err.code}`;
    const msg = t(key, err.detail as Record<string, unknown>);
    return msg === key ? t("errors.generic") : msg;
  }
  return t("errors.generic");
}
