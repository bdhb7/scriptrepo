import { Component, type ErrorInfo, type ReactNode } from "react";

import i18n from "../i18n";

// Last line of defence: a render error shows a message instead of a blank page.
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("render error", error, info.componentStack);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="mx-auto mt-24 max-w-md space-y-3 p-6 text-center">
        <h1 className="text-xl font-semibold">{i18n.t("errors.crashTitle")}</h1>
        <p className="text-sm text-zinc-500">{i18n.t("errors.crashBody")}</p>
        <button
          className="rounded-md bg-indigo-600 px-3 py-1.5 text-sm font-medium text-white"
          onClick={() => window.location.reload()}
        >
          {i18n.t("errors.reload")}
        </button>
      </div>
    );
  }
}
