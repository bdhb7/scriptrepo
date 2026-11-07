import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, useNavigate } from "react-router";

import { api, ApiError, type EnrollResult, type MfaMethod, type MfaStatus } from "../api/client";
import { EmailEnroll, PasskeyEnroll, RecoveryCodes, TotpEnroll } from "../components/mfa";
import { Alert, Card } from "../components/ui";

// Reached after a correct password when 2FA is mandatory but not configured yet.
export function MfaSetupPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [method, setMethod] = useState<MfaMethod>("totp");
  const [codes, setCodes] = useState<string[] | null>(null);

  const status = useQuery({
    queryKey: ["mfa-status"],
    queryFn: () => api<MfaStatus>("/api/account/mfa"),
    retry: false,
  });

  if (status.error instanceof ApiError && status.error.status === 401) {
    return <Navigate to="/login" replace />;
  }
  if (!status.data) return <Card>{t("common.loading")}</Card>;

  const done = (r: EnrollResult) => {
    if (r.me) qc.setQueryData(["me"], r.me);
    if (r.recovery_codes) setCodes(r.recovery_codes);
    else navigate("/");
  };

  if (codes) {
    return (
      <Card>
        <RecoveryCodes codes={codes} onClose={() => navigate("/")} />
      </Card>
    );
  }

  return (
    <Card>
      <div className="space-y-4">
        <h1 className="text-xl font-semibold">{t("mfa.setup.title")}</h1>
        <Alert kind="ok">{t("mfa.setup.why")}</Alert>
        <div role="tablist" className="flex flex-wrap gap-1 text-sm">
          {status.data.setup_methods.map((m) => (
            <button
              key={m}
              role="tab"
              aria-selected={m === method}
              onClick={() => setMethod(m)}
              className={`rounded px-2 py-1 ${m === method ? "bg-zinc-200 dark:bg-zinc-800" : "hover:bg-zinc-100 dark:hover:bg-zinc-900"}`}
            >
              {t(`mfa.method.${m}`)}
            </button>
          ))}
        </div>
        {method === "totp" && <TotpEnroll onDone={done} />}
        {method === "webauthn" && <PasskeyEnroll onDone={done} />}
        {method === "email" && <EmailEnroll onDone={done} />}
      </div>
    </Card>
  );
}
