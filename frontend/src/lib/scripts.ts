import type { Language } from "../api/client";

export const LANGUAGES: Language[] = ["bash", "sh", "powershell", "python", "batch", "other"];

export const LANGUAGE_LABELS: Record<Language, string> = {
  bash: "Bash",
  sh: "sh",
  powershell: "PowerShell",
  python: "Python",
  batch: "Batch/CMD",
  other: "Other",
};

export const LANGUAGE_COLORS: Record<Language, string> = {
  bash: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200",
  sh: "bg-teal-100 text-teal-800 dark:bg-teal-900 dark:text-teal-200",
  powershell: "bg-sky-100 text-sky-800 dark:bg-sky-900 dark:text-sky-200",
  python: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  batch: "bg-slate-200 text-slate-800 dark:bg-slate-800 dark:text-slate-200",
  other: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
};

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export type DiffLine = { kind: "add" | "del" | "hunk" | "ctx" | "meta"; text: string };

// Classifies the lines of a unified diff for rendering.
export function parseUnifiedDiff(diff: string): DiffLine[] {
  if (!diff) return [];
  return diff.split("\n").map((text) => {
    if (text.startsWith("+++") || text.startsWith("---")) return { kind: "meta", text };
    if (text.startsWith("@@")) return { kind: "hunk", text };
    if (text.startsWith("+")) return { kind: "add", text };
    if (text.startsWith("-")) return { kind: "del", text };
    return { kind: "ctx", text };
  });
}
