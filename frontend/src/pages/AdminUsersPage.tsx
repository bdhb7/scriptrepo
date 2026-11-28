import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, ApiError, type Page, type User, type UserBrief } from "../api/client";
import { Modal, useConfirm, useToast } from "../components/feedback";
import { Alert, Badge, Button, Field } from "../components/ui";
import { useMe } from "../hooks/useMe";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";

const STATUS_COLORS: Record<User["status"], string> = {
  active: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
  invited: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200",
  disabled: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
};

export function AdminUsersPage() {
  const { t, i18n } = useTranslation();
  useTitle(t("users.title"));
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const { data: me } = useMe();
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [inviting, setInviting] = useState(false);
  const [deleting, setDeleting] = useState<{ user: User; count: number } | null>(null);

  const users = useQuery({
    queryKey: ["admin-users", q],
    queryFn: () => api<Page<User>>(`/api/admin/users?${new URLSearchParams(q ? { q } : {})}`),
    placeholderData: keepPreviousData,
  });

  const run = useMutation({
    mutationFn: async ({ fn, done }: { fn: () => Promise<unknown>; done?: string }) => {
      await fn();
      return done;
    },
    onSuccess: (done) => {
      setError(null);
      if (done) toast(done);
      qc.invalidateQueries({ queryKey: ["admin-users"] });
    },
    onError: (err) => setError(errorMessage(t, err)),
  });

  const act = (user: User, action: string) =>
    run.mutate({ fn: () => api(`/api/admin/users/${user.id}/${action}`, { method: "POST" }), done: t("common.saved") });

  const remove = async (user: User) => {
    const ok = await confirm({
      title: t("users.delete"),
      body: t("users.confirmDelete", { email: user.email }),
      confirmLabel: t("users.delete"),
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/admin/users/${user.id}`, { method: "DELETE" });
      toast(t("users.deleted"));
      qc.invalidateQueries({ queryKey: ["admin-users"] });
    } catch (err) {
      // Still owns scripts: pick a recipient first.
      if (err instanceof ApiError && err.code === "scripts_need_transfer") {
        setDeleting({ user, count: Number(err.detail.count) });
      } else {
        setError(errorMessage(t, err));
      }
    }
  };

  const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString(i18n.language) : t("users.never"));

  const actions = (u: User): ReactNode => {
    const self = u.id === me?.user.id;
    return (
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
                onClick={async () =>
                  (await confirm({
                    title: t("users.resetMfa"),
                    body: t("users.confirmResetMfa", { email: u.email }),
                    confirmLabel: t("users.resetMfa"),
                    danger: true,
                  })) && act(u, "reset-mfa")
                }
              >
                {t("users.resetMfa")}
              </Button>
            )}
            <Button
              variant="ghost"
              onClick={() =>
                run.mutate({
                  fn: () =>
                    api(`/api/admin/users/${u.id}`, {
                      method: "PATCH",
                      body: { role: u.role === "admin" ? "user" : "admin" },
                    }),
                  done: t("common.saved"),
                })
              }
            >
              {u.role === "admin" ? t("users.makeUser") : t("users.makeAdmin")}
            </Button>
            <Button variant="ghost" onClick={() => act(u, u.status === "disabled" ? "enable" : "disable")}>
              {u.status === "disabled" ? t("users.enable") : t("users.disable")}
            </Button>
            <Button variant="danger" onClick={() => remove(u)}>
              {t("users.delete")}
            </Button>
          </>
        )}
      </div>
    );
  };

  const badges = (u: User) => (
    <div className="flex flex-wrap gap-1">
      <Badge color={STATUS_COLORS[u.status]}>{t(`status.${u.status}`)}</Badge>
      {u.locked && <Badge color="bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">{t("users.locked")}</Badge>}
      {u.mfa_enabled ? (
        <Badge color="bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">2FA</Badge>
      ) : (
        u.mfa_required && (
          <Badge color="bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200">{t("users.mfaPending")}</Badge>
        )
      )}
    </div>
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-xl font-semibold">{t("users.title")}</h1>
        <input
          type="search"
          aria-label={t("users.search")}
          placeholder={t("users.search")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="w-full rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 text-sm sm:w-64 dark:border-zinc-700"
        />
        <Button onClick={() => setInviting(true)}>{t("users.invite")}</Button>
      </div>

      {error && <Alert>{error}</Alert>}
      {users.isLoading && <p>{t("common.loading")}</p>}

      {/* Phones: cards */}
      <ul className="space-y-3 md:hidden">
        {users.data?.items.map((u) => (
          <li key={u.id} className="space-y-2 rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
            <div>
              <div className="font-medium">
                {u.display_name} <span className="text-sm font-normal text-zinc-500">· {t(`role.${u.role}`)}</span>
              </div>
              <div className="break-all text-sm text-zinc-500">{u.email}</div>
            </div>
            {badges(u)}
            <div className="text-xs text-zinc-500">
              {t("users.lastLogin")}: {fmt(u.last_login_at)}
            </div>
            {actions(u)}
          </li>
        ))}
      </ul>

      {/* Wider screens: table */}
      <div className="hidden overflow-x-auto rounded-lg border border-zinc-200 md:block dark:border-zinc-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-50 text-xs uppercase text-zinc-500 dark:bg-zinc-900">
            <tr>
              <th className="px-3 py-2">{t("users.email")}</th>
              <th className="px-3 py-2">{t("users.role")}</th>
              <th className="px-3 py-2">{t("users.status")}</th>
              <th className="px-3 py-2">{t("users.lastLogin")}</th>
              <th className="px-3 py-2">{t("users.actions")}</th>
            </tr>
          </thead>
          <tbody>
            {users.data?.items.map((u) => (
              <tr key={u.id} className="border-t border-zinc-200 align-top dark:border-zinc-800">
                <td className="px-3 py-2">
                  <div className="font-medium">{u.display_name}</div>
                  <div className="text-zinc-500">{u.email}</div>
                </td>
                <td className="px-3 py-2">{t(`role.${u.role}`)}</td>
                <td className="px-3 py-2">{badges(u)}</td>
                <td className="px-3 py-2">{fmt(u.last_login_at)}</td>
                <td className="px-3 py-2">{actions(u)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {inviting && (
        <InviteDialog
          onClose={() => setInviting(false)}
          onDone={(email) => {
            setInviting(false);
            toast(t("users.invited", { email }));
            qc.invalidateQueries({ queryKey: ["admin-users"] });
          }}
        />
      )}
      {deleting && (
        <TransferDialog
          user={deleting.user}
          count={deleting.count}
          onClose={() => setDeleting(null)}
          onDone={() => {
            setDeleting(null);
            toast(t("users.deleted"));
            qc.invalidateQueries({ queryKey: ["admin-users"] });
          }}
        />
      )}
    </div>
  );
}

function InviteDialog({ onClose, onDone }: { onClose: () => void; onDone: (email: string) => void }) {
  const { t, i18n } = useTranslation();
  const [form, setForm] = useState({ email: "", display_name: "", role: "user" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/api/admin/users", { method: "POST", body: { ...form, locale: i18n.language } });
      onDone(form.email);
    } catch (err) {
      setError(errorMessage(t, err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("users.invite")} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        {error && <Alert>{error}</Alert>}
        <Field label={t("users.email")} type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        <Field label={t("users.name")} required maxLength={100} value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
        <label className="block text-sm">
          <span className="mb-1 block font-medium">{t("users.role")}</span>
          <select
            value={form.role}
            onChange={(e) => setForm({ ...form, role: e.target.value })}
            className="w-full rounded-md border border-zinc-300 bg-white px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
          >
            <option value="user">{t("role.user")}</option>
            <option value="admin">{t("role.admin")}</option>
          </select>
        </label>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" disabled={busy}>
            {t("users.send")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function TransferDialog({
  user,
  count,
  onClose,
  onDone,
}: {
  user: User;
  count: number;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const [q, setQ] = useState("");
  const [target, setTarget] = useState<UserBrief | null>(null);
  const [error, setError] = useState<string | null>(null);
  const candidates = useQuery({
    queryKey: ["user-directory", q],
    queryFn: () => api<UserBrief[]>(`/api/users?${new URLSearchParams({ q })}`),
  });

  const submit = async () => {
    if (!target) return;
    try {
      await api(`/api/admin/users/${user.id}?transfer_to=${target.id}`, { method: "DELETE" });
      onDone();
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  return (
    <Modal title={t("users.transferTitle")} onClose={onClose}>
      <p className="text-sm">{t("users.transferPrompt", { count, email: user.email })}</p>
      {error && <Alert>{error}</Alert>}
      <input
        type="search"
        aria-label={t("sharing.findUser")}
        placeholder={t("sharing.findUser")}
        value={q}
        onChange={(e) => setQ(e.target.value)}
        className="w-full rounded-md border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700"
      />
      <ul className="max-h-60 overflow-y-auto text-sm" role="listbox" aria-label={t("users.transferTitle")}>
        {candidates.data
          ?.filter((u) => u.id !== user.id)
          .map((u) => (
            <li key={u.id}>
              <button
                type="button"
                role="option"
                aria-selected={target?.id === u.id}
                onClick={() => setTarget(u)}
                className={`w-full rounded px-2 py-1.5 text-left ${target?.id === u.id ? "bg-indigo-100 dark:bg-indigo-900" : "hover:bg-zinc-100 dark:hover:bg-zinc-800"}`}
              >
                {u.display_name} <span className="text-zinc-500">{u.email}</span>
              </button>
            </li>
          ))}
      </ul>
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" onClick={onClose}>
          {t("common.cancel")}
        </Button>
        <Button type="button" variant="danger" disabled={!target} onClick={submit}>
          {t("users.transferAndDelete")}
        </Button>
      </div>
    </Modal>
  );
}
