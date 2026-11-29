import { lazy, type ReactNode, Suspense } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, Route, Routes, useLocation } from "react-router";

import { ApiError } from "./api/client";

import { Layout } from "./components/Layout";
import { ReauthDialog } from "./components/ReauthDialog";
import { useMe } from "./hooks/useMe";
import { AdminUsersPage } from "./pages/AdminUsersPage";
import { InvitePage } from "./pages/InvitePage";
import { LoginPage } from "./pages/LoginPage";
import { MfaSetupPage } from "./pages/MfaSetupPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { RegisterPage } from "./pages/RegisterPage";
import { ScriptsPage } from "./pages/ScriptsPage";
import { SecurityPage } from "./pages/SecurityPage";
import {
  ConfirmEmailPage,
  EmergencyLockPage,
  ForgotPasswordPage,
  ResetPasswordPage,
} from "./pages/TokenPages";

// CodeMirror is large: load it only on pages that show or edit code.
const ScriptDetailPage = lazy(() =>
  import("./pages/ScriptDetailPage").then((m) => ({ default: m.ScriptDetailPage })),
);
const PublicListPage = lazy(() =>
  import("./pages/PublicPages").then((m) => ({ default: m.PublicListPage })),
);
const PublicScriptPage = lazy(() =>
  import("./pages/PublicPages").then((m) => ({ default: m.PublicScriptPage })),
);
const SharedLinkPage = lazy(() =>
  import("./pages/PublicPages").then((m) => ({ default: m.SharedLinkPage })),
);
const AdminApprovalsPage = lazy(() =>
  import("./pages/AdminPages").then((m) => ({ default: m.AdminApprovalsPage })),
);
const AdminAuditPage = lazy(() =>
  import("./pages/AdminAuditPage").then((m) => ({ default: m.AdminAuditPage })),
);
const AdminSettingsPage = lazy(() =>
  import("./pages/AdminPages").then((m) => ({ default: m.AdminSettingsPage })),
);
const ScriptEditPage = lazy(() =>
  import("./pages/ScriptEditPage").then((m) => ({ default: m.ScriptEditPage })),
);

function Lazy({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  return <Suspense fallback={<p>{t("common.loading")}</p>}>{children}</Suspense>;
}

function RequireAuth({ admin = false, children }: { admin?: boolean; children: ReactNode }) {
  const { t } = useTranslation();
  const { data: me, isLoading, error } = useMe();
  const location = useLocation();
  if (isLoading) return <p>{t("common.loading")}</p>;
  if (error instanceof ApiError && error.code === "mfa_setup_required") {
    return <Navigate to="/setup-2fa" replace />;
  }
  // Remember where the user was going; LoginPage sends them back there.
  if (!me) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  if (admin && me.user.role !== "admin") return <Navigate to="/" replace />;
  return <Suspense fallback={<p>{t("common.loading")}</p>}>{children}</Suspense>;
}

export function App() {
  return (
    <>
      <ReauthDialog />
      <Routes>
        <Route element={<Layout />}>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/invite" element={<InvitePage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/setup-2fa" element={<MfaSetupPage />} />
          <Route path="/public" element={<Lazy><PublicListPage /></Lazy>} />
          <Route path="/p/:slug" element={<Lazy><PublicScriptPage /></Lazy>} />
          <Route path="/l/:slug" element={<Lazy><SharedLinkPage /></Lazy>} />
          <Route
            path="/admin/approvals"
            element={
              <RequireAuth admin>
                <AdminApprovalsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/admin/audit"
            element={
              <RequireAuth admin>
                <AdminAuditPage />
              </RequireAuth>
            }
          />
          <Route
            path="/admin/settings"
            element={
              <RequireAuth admin>
                <AdminSettingsPage />
              </RequireAuth>
            }
          />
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
                <ScriptsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/scripts/new"
            element={
              <RequireAuth>
                <ScriptEditPage />
              </RequireAuth>
            }
          />
          <Route
            path="/s/:slug"
            element={
              <RequireAuth>
                <ScriptDetailPage />
              </RequireAuth>
            }
          />
          <Route
            path="/s/:slug/edit"
            element={
              <RequireAuth>
                <ScriptEditPage />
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
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </>
  );
}
