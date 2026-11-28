import { useEffect } from "react";

/** Browser tab title: "<page> · ScriptRepo". */
export function useTitle(page?: string) {
  useEffect(() => {
    document.title = page ? `${page} · ScriptRepo` : "ScriptRepo";
  }, [page]);
}
