import i18n from "i18next";
import { beforeAll, describe, expect, it } from "vitest";

import { ApiError } from "../api/client";
import en from "../i18n/en.json";
import vi from "../i18n/vi.json";
import { errorMessage } from "./errors";

beforeAll(async () => {
  await i18n.init({ resources: { vi: { translation: vi } }, lng: "vi" });
});

describe("errorMessage", () => {
  it("maps known codes", () => {
    expect(errorMessage(i18n.t, new ApiError(401, "invalid_credentials"))).toBe(
      vi.errors.invalid_credentials,
    );
  });

  it("falls back to generic for unknown codes", () => {
    expect(errorMessage(i18n.t, new ApiError(500, "weird"))).toBe(vi.errors.generic);
  });

  it("joins weak password reasons", () => {
    const err = new ApiError(422, "weak_password", { errors: ["password_too_short"] });
    expect(errorMessage(i18n.t, err)).toBe(vi.errors.password_too_short);
  });
});

describe("translations", () => {
  const keys = (o: object, p = ""): string[] =>
    Object.entries(o).flatMap(([k, v]) =>
      typeof v === "object" ? keys(v, `${p}${k}.`) : [`${p}${k}`],
    );

  it("vi and en have the same keys", () => {
    expect(keys(en).sort()).toEqual(keys(vi).sort());
  });
});
