import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, ApiError, type Page, type User, type UserBrief } from "../api/client";
import { Alert, Badge, Button, Field } from "../components/ui";
import { useMe } from "../hooks/useMe";
import { errorMessage } from "../lib/errors";

const STATUS_COLORS: Record<User["status"], string> = {
  active: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
  invited: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200",
  disabled: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
};

export function AdminUsersPage() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const { data: me } = useMe();
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ email: "", display_name: "", role: "user" });
  const [showInvite, setShowInvite] = useState(false);

  const users = useQuery({
    queryKey: ["admin-users", q],
    queryFn: () =>
      api<Page<User>>(`/api/admin/users?${new URLSearchParams(q ? { q } : {})}`),
  });

  const run = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => {
      setError(null);
      qc.invalidateQueries({ queryKey: ["admin-users"] });
    },
    onError: (err) => setError(errorMessage(t, err)),
  });

  const act = (user: User, action: string) =>
    run.mutate(() => api(`/api/admin/users/${user.id}/${action}`, { method: "POST" }));

  // A user who still owns scripts can only be deleted after naming a recipient.
  const deleteUser = async (user: User) => {
    try {
      await api(`/api/admin/users/${user.id}`, { method: "DELETE" });
    } catch (err) {
      if (!(err instanceof ApiError) || err.code !== "scripts_need_transfer") throw err;
      const email = prompt(t("users.transferPrompt", { count: Number(err.detail.count), email: user.email }));
      if (!email) return;
      const matches = await api<UserBrief[]>(`/api/users?${new URLSearchParams({ q: email.trim() })}`);
      const target = matches.find((m) => m.email === email.trim().toLowerCase());
      if (!target) throw new ApiError(404, "invalid_transfer_target");
      await api(`/api/admin/users/${user.id}?transfer_to=${target.id}`, { method: "DELETE" });
    }
  };

  const invite = (e: FormEvent) => {
    e.preventDefault();
    run.mutate(async () => {
      await api("/api/admin/users", { method: "POST", body: { ...form, locale: i18n.language } });
      setForm({ email: "", display_name: "", role: "user" });
      setShowInvite(false);
    });
  };

  const fmt = (iso: string | null) =>
    iso ? new Date(iso).toLocaleString(i18n.language) : t("users.never");

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-xl font-semibold">{t("users.title")}</h1>
        <input
          type="search"
          placeholder={t("users.search")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="w-64 max-w-full rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700"
        />
        <Button onClick={() => setShowInvite((v) => !v)}>{t("users.invite")}</Button>
      </div>

      {error && <Alert>{error}</Alert>}

      {showInvite && (
        <form
          onSubmit={invite}
          className="grid gap-3 rounded-lg border border-zinc-200 p-4 sm:grid-cols-4 dark:border-zinc-800"
        >
          <Field
            label={t("users.email")}
            type="email"
            required
            value={form.email}
            onChange={(e) => setForm({ ...form, email: e.target.value })}
          />
          <Field
            label={t("users.name")}
            required
            maxLength={100}
            value={form.display_name}
            onChange={(e) => setForm({ ...form, display_name: e.target.value })}
          />
          <label className="block text-sm">
            <span className="mb-1 block font-medium">{t("users.role")}</span>
            <select
              value={form.role}
              onChange={(e) => setForm({ ...form, role: e.target.value })}
              className="w-full rounded-md border border-zinc-300 bg-transparent px-3 py-2 dark:border-zinc-700"
            >
              <option value="user">{t("role.user")}</option>
              <option value="admin">{t("role.admin")}</option>
            </select>
          </label>
          <div className="flex items-end">
            <Button type="submit" disabled={run.isPending} className="w-full">
              {t("users.send")}
            </Button>
          </div>
        </form>
      )}

      <div className="overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-50 text-xs uppercase text-zinc-500 dark:bg-zinc-900">
            <tr>
              <th className="px-3 py-2">{t("users.email")}</th>
              <th className="px-3 py-2">{t("users.role")}</th>
              <th className="px-3 py-2">{t("users.status")}</th>
              <th className="hidden px-3 py-2 md:table-cell">{t("users.lastLogin")}</th>
              <th className="px-3 py-2">{t("users.actions")}</th>
            </tr>
          </thead>
          <tbody>
            {users.isLoading && (
              <tr>
                <td className="px-3 py-4" colSpan={5}>
                  {t("common.loading")}
                </td>
              </tr>
            )}
            {users.data?.items.map((u) => {
              const self = u.id === me?.user.id;
              return (
                <tr key={u.id} className="border-t border-zinc-200 dark:border-zinc-800">
                  <td className="px-3 py-2">
                    <div className="font-medium">{u.display_name}</div>
                    <div className="text-zinc-500">{u.email}</div>
                  </td>
                  <td className="px-3 py-2">{t(`role.${u.role}`)}</td>
                  <td className="space-x-1 px-3 py-2">
                    <Badge color={STATUS_COLORS[u.status]}>{t(`status.${u.status}`)}</Badge>
                    {u.locked && (
                      <Badge color="bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">
                        {t("users.locked")}
                      </Badge>
                    )}
                    {u.mfa_enabled ? (
                      <Badge color="bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">
                        2FA
                      </Badge>
                    ) : (
                      u.mfa_required && (
                        <Badge color="bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200">
                          {t("users.mfaPending")}
                        </Badge>
                      )
                    )}
                  </td>
                  <td className="hidden px-3 py-2 md:table-cell">{fmt(u.last_login_at)}</td>
                  <td className="px-3 py-2">
                    <div className="flex flex-wrap gap-1">
                      {u.status === "invited" && (
                        <Button variant="ghost" onClick={() => act(u, "resend-invite")}>
                          {t("users.resend")}
                        </Button>
                      )}
                      {u.locked && (
                        <Button variant="ghost" onClick={() => act(u, "unlock")}>
                          {t("users.unlock")}
                        </Button>
                      )}
                      {!self && (
                        <>
                          {u.mfa_enabled && (
                            <Button
                              variant="ghost"
                              onClick={() =>
                                confirm(t("users.confirmResetMfa", { email: u.email })) && act(u, "reset-mfa")
                              }
                            >
                              {t("users.resetMfa")}
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            onClick={() =>
                              run.mutate(() =>
                                api(`/api/admin/users/${u.id}`, {
                                  method: "PATCH",
                                  body: { role: u.role === "admin" ? "user" : "admin" },
                                }),
                              )
                            }
                          >
                            {u.role === "admin" ? t("users.makeUser") : t("users.makeAdmin")}
                          </Button>
                          <Button
                            variant="ghost"
                            onClick={() => act(u, u.status === "disabled" ? "enable" : "disable")}
                          >
                            {u.status === "disabled" ? t("users.enable") : t("users.disable")}
                          </Button>
                          <Button
                            variant="danger"
                            onClick={() =>
                              confirm(t("users.confirmDelete", { email: u.email })) &&
                              run.mutate(() => deleteUser(u))
                            }
                          >
                            {t("users.delete")}
                          </Button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
