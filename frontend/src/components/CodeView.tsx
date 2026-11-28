import { python } from "@codemirror/lang-python";
import { StreamLanguage } from "@codemirror/language";
import { powerShell } from "@codemirror/legacy-modes/mode/powershell";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { Compartment, EditorState, type Extension } from "@codemirror/state";
import { oneDark } from "@codemirror/theme-one-dark";
import { EditorView } from "@codemirror/view";
import { basicSetup } from "codemirror";
import { useEffect, useRef } from "react";

import type { Language } from "../api/client";

function languageExtension(language: Language): Extension {
  switch (language) {
    case "bash":
    case "sh":
      return StreamLanguage.define(shell);
    case "powershell":
      return StreamLanguage.define(powerShell);
    case "python":
      return python();
    default:
      return [];
  }
}

const isDark = () => document.documentElement.classList.contains("dark");

const baseTheme = EditorView.theme({
  "&": { fontSize: "13px" },
  ".cm-scroller": { fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" },
});

type Props = {
  value: string;
  language: Language;
  readOnly?: boolean;
  onChange?: (value: string) => void;
  minHeight?: string;
  maxHeight?: string;
  label?: string;
};

export function CodeView({
  value,
  language,
  readOnly = false,
  onChange,
  minHeight = "12rem",
  maxHeight = "70vh",
  label,
}: Props) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const langConf = useRef(new Compartment());
  const themeConf = useRef(new Compartment());

  useEffect(() => {
    const v = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        doc: value,
        extensions: [
          basicSetup,
          baseTheme,
          EditorView.theme({
            "&": { minHeight, maxHeight },
            ".cm-scroller": { overflow: "auto" },
          }),
          langConf.current.of(languageExtension(language)),
          themeConf.current.of(isDark() ? oneDark : []),
          EditorState.readOnly.of(readOnly),
          EditorView.editable.of(!readOnly),
          EditorView.contentAttributes.of({ "aria-label": label ?? "code" }),
          EditorView.updateListener.of((u) => {
            if (u.docChanged) onChangeRef.current?.(u.state.doc.toString());
          }),
        ],
      }),
    });
    view.current = v;

    // Follow the app's light/dark switch (class on <html>).
    const observer = new MutationObserver(() =>
      v.dispatch({ effects: themeConf.current.reconfigure(isDark() ? oneDark : []) }),
    );
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => {
      observer.disconnect();
      v.destroy();
    };
    // Created once; value/language changes are applied below.
  }, []);

  useEffect(() => {
    view.current?.dispatch({ effects: langConf.current.reconfigure(languageExtension(language)) });
  }, [language]);

  useEffect(() => {
    const v = view.current;
    // CodeMirror stores "\n"; compare normalised so CRLF content does not loop.
    if (v && v.state.doc.toString() !== value.replace(/\r\n?/g, "\n")) {
      v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: value } });
    }
  }, [value]);

  return (
    <div
      ref={host}
      className="overflow-hidden rounded-md border border-zinc-300 dark:border-zinc-700"
    />
  );
}
