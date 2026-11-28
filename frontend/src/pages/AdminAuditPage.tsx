import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Fragment, useState } from "react";
import { useTranslation } from "react-i18next";

import { api, type Page } from "../api/client";
import { useToast } from "../components/feedback";
import { Alert, Badge, Button } from "../components/ui";
import { errorMessage } from "../lib/errors";
import { useTitle } from "../lib/useTitle";

type AuditRow = {
  id: number;
  ts: string;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  success: boolean;
  target_type: string | null;
  target_id: string | null;
  ip: string | null;
  meta: Record<string, unknown>;
};

type Filters = { action: string; actor: string; success: string; since: string; until: string };
const EMPTY: Filters = { action: "", actor: "", success: "", since: "", until: "" };
const PAGE_SIZE = 50;
const input = "rounded-md border border-zinc-300 bg-transparent px-2 py-1.5 text-sm dark:border-zinc-700";

function query(f: Filters): URLSearchParams {
  const p = new URLSearchParams();
  if (f.action) p.set("action", f.action);
  if (f.actor) p.set("actor", f.actor);
  if (f.success) p.set("success", f.success);
  // Date inputs are local days: send the matching UTC instants.
  if (f.since) p.set("since", new Date(`${f.since}T00:00:00`).toISOString());
  if (f.until) p.set("until", new Date(`${f.until}T23:59:59.999`).toISOString());
  return p;
}

export function AdminAuditPage() {
  const { t, i18n } = useTranslation();
  useTitle(t("audit.title"));
  const toast = useToast();
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const actions = useQuery({ queryKey: ["audit-actions"], queryFn: () => api<string[]>("/api/admin/audit/actions") });
  const rows = useQuery({
    queryKey: ["audit", filters, page],
    queryFn: () => {
      const p = query(filters);
      p.set("page", String(page));
      p.set("page_size", String(PAGE_SIZE));
      return api<Page<AuditRow>>(`/api/admin/audit?${p}`);
    },
    placeholderData: keepPreviousData,
  });

  const set = (key: keyof Filters, value: string) => {
    setFilters((f) => ({ ...f, [key]: value }));
    setPage(1);
  };

  const exportCsv = async () => {
    setError(null);
    try {
      // Needs sudo: the API client shows the re-auth dialog and retries.
      const csv = await api<string>(`/api/admin/audit.csv?${query(filters)}`);
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `audit-log-${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      toast(t("audit.exported"));
    } catch (err) {
      setError(errorMessage(t, err));
    }
  };

  const total = rows.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-xl font-semibold">{t("audit.title")}</h1>
        <Button variant="ghost" onClick={exportCsv}>
          {t("audit.export")}
        </Button>
      </div>
      <p className="text-sm text-zinc-500">{t("audit.hint")}</p>

      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
        <select aria-label={t("audit.action")} value={filters.action} onChange={(e) => set("action", e.target.value)} className={input}>
          <option value="">{t("audit.allActions")}</option>
          {/* Prefixes first (auth., script., …), then exact actions. */}
          {[...new Set((actions.data ?? []).map((a) => `${a.split(".")[0]}.`))].map((p) => (
            <option key={p} value={p}>
              {p}*
            </option>
          ))}
          {actions.data?.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
        <input type="search" aria-label={t("audit.actor")} placeholder={t("audit.actor")} value={filters.actor} onChange={(e) => set("actor", e.target.value)} className={input} />
        <select aria-label={t("audit.result")} value={filters.success} onChange={(e) => set("success", e.target.value)} className={input}>
          <option value="">{t("audit.anyResult")}</option>
          <option value="true">{t("audit.ok")}</option>
          <option value="false">{t("audit.failed")}</option>
        </select>
        <input type="date" aria-label={t("audit.since")} value={filters.since} onChange={(e) => set("since", e.target.value)} className={input} />
        <input type="date" aria-label={t("audit.until")} value={filters.until} onChange={(e) => set("until", e.target.value)} className={input} />
      </div>
      {JSON.stringify(filters) !== JSON.stringify(EMPTY) && (
        <button className="text-sm text-indigo-600 hover:underline" onClick={() => setFilters(EMPTY)}>
          {t("audit.clear")}
        </button>
      )}

      {error && <Alert>{error}</Alert>}
      {rows.isError && <Alert>{errorMessage(t, rows.error)}</Alert>}

      <div className="overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-50 text-xs uppercase text-zinc-500 dark:bg-zinc-900">
            <tr>
              <th className="px-3 py-2">{t("audit.time")}</th>
              <th className="px-3 py-2">{t("audit.action")}</th>
              <th className="px-3 py-2">{t("audit.actor")}</th>
              <th className="hidden px-3 py-2 md:table-cell">{t("audit.target")}</th>
              <th className="hidden px-3 py-2 lg:table-cell">IP</th>
            </tr>
          </thead>
          <tbody>
            {rows.data?.items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-3 py-6 text-center text-zinc-500">
                  {t("audit.empty")}
                </td>
              </tr>
            )}
            {rows.data?.items.map((r) => (
              <Fragment key={r.id}>
                <tr
                  className="cursor-pointer border-t border-zinc-200 hover:bg-zinc-50 dark:border-zinc-800 dark:hover:bg-zinc-900"
                  onClick={() => setOpen(open === r.id ? null : r.id)}
                  aria-expanded={open === r.id}
                >
                  <td className="whitespace-nowrap px-3 py-2 text-xs">{fmt(r.ts)}</td>
                  <td className="px-3 py-2">
                    <code className="text-xs">{r.action}</code>{" "}
                    {!r.success && <Badge color="bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">{t("audit.failed")}</Badge>}
                  </td>
                  <td className="break-all px-3 py-2 text-xs">{r.actor_email ?? "—"}</td>
                  <td className="hidden px-3 py-2 text-xs md:table-cell">
                    {r.target_type ? `${r.target_type}:${r.target_id?.slice(0, 8)}` : "—"}
                  </td>
                  <td className="hidden px-3 py-2 text-xs lg:table-cell">{r.ip ?? "—"}</td>
                </tr>
                {open === r.id && (
                  <tr className="bg-zinc-50 dark:bg-zinc-900">
                    <td colSpan={5} className="px-3 py-2">
                      <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-[8rem_1fr]">
                        <dt className="text-zinc-500">#</dt>
                        <dd>{r.id}</dd>
                        <dt className="text-zinc-500">{t("audit.target")}</dt>
                        <dd className="break-all">{r.target_type ? `${r.target_type} ${r.target_id}` : "—"}</dd>
                        <dt className="text-zinc-500">IP</dt>
                        <dd>{r.ip ?? "—"}</dd>
                        <dt className="text-zinc-500">{t("audit.details")}</dt>
                        <dd>
                          <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono">{JSON.stringify(r.meta, null, 2)}</pre>
                        </dd>
                      </dl>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between text-sm text-zinc-500">
        <span>{t("audit.total", { count: total })}</span>
        {pages > 1 && (
          <div className="flex items-center gap-2">
            <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>
              ←
            </Button>
            <span>
              {page} / {pages}
            </span>
            <Button variant="ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>
              →
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
