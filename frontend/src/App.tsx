import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, Route, Routes } from "react-router";

import { ApiError } from "./api/client";

import { Layout } from "./components/Layout";
import { ReauthDialog } from "./components/ReauthDialog";
import { useMe } from "./hooks/useMe";
import { AdminUsersPage } from "./pages/AdminUsersPage";
import { InvitePage } from "./pages/InvitePage";
import { LoginPage } from "./pages/LoginPage";
import { MfaSetupPage } from "./pages/MfaSetupPage";
import { SecurityPage } from "./pages/SecurityPage";
import {
  ConfirmEmailPage,
  EmergencyLockPage,
  ForgotPasswordPage,
  ResetPasswordPage,
} from "./pages/TokenPages";

function RequireAuth({ admin = false, children }: { admin?: boolean; children: ReactNode }) {
  const { t } = useTranslation();
  const { data: me, isLoading, error } = useMe();
  if (isLoading) return <p>{t("common.loading")}</p>;
  if (error instanceof ApiError && error.code === "mfa_setup_required") {
    return <Navigate to="/setup-2fa" replace />;
  }
  if (!me) return <Navigate to="/login" replace />;
  if (admin && me.user.role !== "admin") return <Navigate to="/" replace />;
  return <>{children}</>;
}

function HomePage() {
  const { t } = useTranslation();
  return <p className="text-zinc-500">{t("home.placeholder")}</p>;
}

export function App() {
  return (
    <>
      <ReauthDialog />
      <Routes>
        <Route element={<Layout />}>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/invite" element={<InvitePage />} />
          <Route path="/setup-2fa" element={<MfaSetupPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />
          <Route path="/confirm-email" element={<ConfirmEmailPage />} />
          <Route path="/emergency-lock" element={<EmergencyLockPage />} />
          <Route
            path="/account/security"
            element={
              <RequireAuth>
                <SecurityPage />
              </RequireAuth>
            }
          />
          <Route
            path="/"
            element={
              <RequireAuth>
                <HomePage />
              </RequireAuth>
            }
          />
          <Route
            path="/admin/users"
            element={
              <RequireAuth admin>
                <AdminUsersPage />
              </RequireAuth>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </>
  );
}
