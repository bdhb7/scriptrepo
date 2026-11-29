// App-wide feedback: toasts ("Đã copy", "Đã lưu") and promise-based confirm dialogs that
// replace window.confirm (unstyled, blocks the page, not translatable button labels).

import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";

import { copyText } from "../lib/clipboard";
import { Button } from "./ui";

// --- toasts --------------------------------------------------------------------------

type Toast = { id: number; text: string; kind: "ok" | "error" };
type ToastFn = (text: string, kind?: Toast["kind"]) => void;

const ToastContext = createContext<ToastFn>(() => {});

export function useToast(): ToastFn {
  return useContext(ToastContext);
}

/** Copy to the clipboard and confirm with a toast. */
export function useCopy() {
  const toast = useToast();
  const { t } = useTranslation();
  return async (text: string) => {
    const ok = await copyText(text);
    toast(ok ? t("feedback.copied") : t("feedback.copyFailed"), ok ? "ok" : "error");
    return ok;
  };
}

/** Icon-only copy button; shows a check mark for a moment after a successful copy. */
export function CopyButton({
  text,
  label,
  tone = "plain",
  className = "",
}: {
  text: string;
  /** Accessible name / tooltip, e.g. "Sao chép: curl | bash". */
  label?: string;
  /** "dark" for use next to the dark code blocks (one-liners). */
  tone?: "plain" | "dark";
  className?: string;
}) {
  const { t } = useTranslation();
  const copy = useCopy();
  const [done, setDone] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const name = label ?? t("script.copy");
  const tones = {
    plain:
      "text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-100",
    dark: "bg-zinc-900 text-zinc-300 hover:bg-zinc-700 hover:text-white",
  }[tone];
  return (
    <button
      type="button"
      aria-label={name}
      title={name}
      onClick={async () => {
        if (await copy(text)) {
          setDone(true);
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setDone(false), 1500);
        }
      }}
      className={`inline-flex shrink-0 items-center justify-center rounded-md p-1.5 transition focus-visible:outline-2 focus-visible:outline-zinc-500 ${tones} ${className}`}
    >
      <svg
        aria-hidden="true"
        viewBox="0 0 24 24"
        className="h-4 w-4"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        {done ? (
          <path d="M20 6 9 17l-5-5" />
        ) : (
          <>
            <rect width="13" height="13" x="9" y="9" rx="2" />
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
          </>
        )}
      </svg>
    </button>
  );
}

// --- modal ---------------------------------------------------------------------------

export function Modal({
  title,
  onClose,
  children,
  wide = false,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const first = panel.current?.querySelector<HTMLElement>(
      "input, select, textarea, button:not([data-close])",
    );
    first?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      previous?.focus(); // give focus back to whatever opened the dialog
    };
  }, [onClose]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/50 p-0 sm:items-center sm:p-4"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={`w-full ${wide ? "sm:max-w-2xl" : "sm:max-w-md"} max-h-[90vh] space-y-4 overflow-y-auto rounded-t-xl bg-white p-5 shadow-xl sm:rounded-xl dark:bg-zinc-900`}
      >
        <div className="flex items-start gap-2">
          <h2 className="mr-auto text-lg font-semibold">{title}</h2>
          <button
            data-close
            type="button"
            aria-label="Close"
            onClick={onClose}
            className="rounded px-2 text-xl leading-none text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800"
          >
            ×
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

// --- confirm -------------------------------------------------------------------------

type ConfirmOptions = { title: string; body?: ReactNode; confirmLabel?: string; danger?: boolean };
type ConfirmFn = (options: ConfirmOptions) => Promise<boolean>;

const ConfirmContext = createContext<ConfirmFn>(async () => false);

export function useConfirm(): ConfirmFn {
  return useContext(ConfirmContext);
}

export function FeedbackProvider({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [pending, setPending] = useState<(ConfirmOptions & { resolve: (ok: boolean) => void }) | null>(
    null,
  );
  const nextId = useRef(1);

  const toast = useCallback<ToastFn>((text, kind = "ok") => {
    const id = nextId.current++;
    setToasts((list) => [...list.slice(-3), { id, text, kind }]);
    setTimeout(() => setToasts((list) => list.filter((x) => x.id !== id)), 2500);
  }, []);

  const confirm = useCallback<ConfirmFn>(
    (options) => new Promise((resolve) => setPending({ ...options, resolve })),
    [],
  );
  const settle = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
  };

  return (
    <ToastContext.Provider value={toast}>
      <ConfirmContext.Provider value={confirm}>
        {children}
        {pending && (
          <Modal title={pending.title} onClose={() => settle(false)}>
            {pending.body && <div className="text-sm text-zinc-600 dark:text-zinc-300">{pending.body}</div>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => settle(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="button" variant={pending.danger ? "danger" : "primary"} onClick={() => settle(true)}>
                {pending.confirmLabel ?? t("common.confirm")}
              </Button>
            </div>
          </Modal>
        )}
        <div
          aria-live="polite"
          className="pointer-events-none fixed inset-x-0 bottom-4 z-[60] flex flex-col items-center gap-2 px-4"
        >
          {toasts.map((x) => (
            <div
              key={x.id}
              role="status"
              className={`pointer-events-auto rounded-full px-4 py-2 text-sm font-medium shadow-lg ${
                x.kind === "ok" ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900" : "bg-red-600 text-white"
              }`}
            >
              {x.kind === "ok" ? "✓ " : "⚠ "}
              {x.text}
            </div>
          ))}
        </div>
      </ConfirmContext.Provider>
    </ToastContext.Provider>
  );
}
