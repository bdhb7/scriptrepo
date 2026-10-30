import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, Route, Routes } from "react-router";

import { Layout } from "./components/Layout";
import { ReauthDialog } from "./components/ReauthDialog";
import { useMe } from "./hooks/useMe";
import { AdminUsersPage } from "./pages/AdminUsersPage";
import { InvitePage } from "./pages/InvitePage";
import { LoginPage } from "./pages/LoginPage";

function RequireAuth({ admin = false, children }: { admin?: boolean; children: ReactNode }) {
  const { t } = useTranslation();
  const { data: me, isLoading } = useMe();
  if (isLoading) return <p>{t("common.loading")}</p>;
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
